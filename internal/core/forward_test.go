package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/testutil"
	"github.com/fredsm/conflux-service-hub/internal/vault"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEmbeddedForwardProxy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			w.WriteHeader(500)
			return
		}
		io.WriteString(w, "origin")
	}))
	defer upstream.Close()
	dest := netip.MustParseAddrPort(strings.TrimPrefix(upstream.URL, "http://"))
	free, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := free.Addr().(*net.TCPAddr).AddrPort()
	free.Close()
	if bind.Port() == 8443 || bind.Port() == 8444 || dest.Port() == 8443 || dest.Port() == 8444 {
		t.Skip("reserved ephemeral port")
	}
	path := filepath.Join(t.TempDir(), "db")
	app, e := OpenWithForwardProxy(ctx, path, vault.DefaultKeyDir(path), nil, nil, nil, false, nil, nil, nil, nil, []netip.AddrPort{bind})
	if e != nil {
		t.Fatal(e)
	}
	defer app.Close()
	now := time.Now()
	if e = app.Store.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := app.Store.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	actor := store.SessionActor{UserID: admin.UserID, TokenHash: []byte("forward-session")}
	if _, e = app.Store.CompleteLogin(ctx, admin, "forward-session", actor.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	ca := testutil.NewCA(t, now, "Forward CA")
	sc, sk := ca.Issue(t, now, x509.ExtKeyUsageServerAuth, "127.0.0.1", now.Add(time.Hour))
	cc, ck := ca.Issue(t, now, x509.ExtKeyUsageClientAuth, "forward-client", now.Add(time.Hour))
	for _, v := range []store.VaultCreate{{ID: "ca", Type: "certificate", Name: "CA", Value: testutil.StringJSON(t, ca.PEM)}, {ID: "keypair", Type: "tls-keypair", Name: "Keypair", Value: testutil.PairJSON(t, sc, sk)}} {
		if _, e = app.Vault.Create(ctx, actor, v, now); e != nil {
			t.Fatal(e)
		}
	}
	defs := []connectivity.Definition{
		{ID: "trust", Name: "Trust", Kind: connectivity.TrustKind, Configuration: connectivity.Configuration{Trust: &connectivity.TrustProfile{Mode: "custom", Authorities: []connectivity.VaultVersionRef{{Ref: "vault://ca", Version: 1}}}}},
		{ID: "server-cert", Name: "Cert", Kind: connectivity.CertificateKind, Configuration: connectivity.Configuration{Certificate: &connectivity.CertificateProfile{Material: connectivity.VaultVersionRef{Ref: "vault://keypair", Version: 1}, TrustProfileID: "trust", Usage: "server", Names: []string{"127.0.0.1"}}}},
		{ID: "edge", Name: "Edge", Kind: connectivity.ListenerKind, Configuration: connectivity.Configuration{Listener: &connectivity.Listener{Address: bind.String(), Protocol: connectivity.ForwardProxyProtocol, Enabled: true, CertificateProfileID: "server-cert", ClientTrustProfileID: "trust", Network: &connectivity.NetworkListener{FluxID: "forward", SourceCIDRs: []string{"127.0.0.1/32"}}}}},
		{ID: "policy", Name: "Policy", Kind: connectivity.DestinationPolicyKind, Configuration: connectivity.Configuration{DestinationPolicy: &connectivity.DestinationPolicy{AllowedHosts: []string{"127.0.0.1"}, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowedPorts: []uint16{dest.Port()}, AllowLoopback: true}}},
	}
	for _, d := range defs {
		if _, e = app.Vault.PutConnectivity(ctx, actor, d, 0, now); e != nil {
			t.Fatal(d.ID, e)
		}
	}
	client, e := app.Store.CreateClient(ctx, actor, "client", "Client", "", now)
	if e != nil {
		t.Fatal(e)
	}
	on := true
	if _, e = app.Store.UpdateClient(ctx, actor, client.ID, store.ClientUpdate{Enabled: &on}, now); e != nil {
		t.Fatal(e)
	}
	invoke := security.Scope{Resource: "flux:forward", Action: "invoke"}
	connect := security.Scope{Resource: "flux:forward", Action: "connect"}
	if _, e = app.Vault.EnrollClientCertificate(ctx, actor, client.ID, store.ClientCertificateEnrollment{Label: "client", TrustProfileID: "trust", CertificatePEM: cc, Scopes: []security.Scope{invoke, connect}}, time.Hour, now); e != nil {
		t.Fatal(e)
	}
	if _, e = app.Store.PutPolicy(ctx, actor, "allow", store.PolicyChange{ClientID: client.ID, Enabled: true, PolicyDefinition: security.PolicyDefinition{Name: "Forward", Rules: []security.Rule{{Effect: "allow", Scope: invoke, Methods: []string{"GET"}}, {Effect: "allow", Scope: connect, Methods: []string{security.ProxyConnectMethod}}}}}, now); e != nil {
		t.Fatal(e)
	}
	if e = app.Plane.Reconcile(ctx); e != nil {
		t.Fatal(e)
	}
	if st, _ := app.Plane.Status("edge"); st.State == "running" {
		t.Fatal("listener without Flux")
	}
	raw, _ := json.Marshal(flux.NetworkSettings{ListenerID: "edge", DestinationPolicyID: "policy", ConnectTimeoutSeconds: 3, IdleSeconds: 5, MaxDurationSeconds: 15, MaxSessions: 4, MaxBytesPerSession: 4096, AllowCONNECT: true})
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "forward", Name: "Forward", Type: flux.HTTPForwardProxyType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"edge", "policy"}, Settings: raw}
	if _, e = app.Orchestrator.Apply(ctx, d, 0); e != nil {
		t.Fatal(e)
	}
	if e = app.Plane.Reconcile(ctx); e != nil {
		t.Fatal(e)
	}
	if st, _ := app.Plane.Status("edge"); st.State != "running" {
		t.Fatal(st)
	}
	pair, e := tls.X509KeyPair([]byte(cc), []byte(ck))
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca.PEM)) {
		t.Fatal("CA")
	}
	cfg := &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	dial := func() *tls.Conn {
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", bind.String(), cfg)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		return c
	}
	attempt := func(text, method string, status int) {
		c := dial()
		defer c.Close()
		if _, e := io.WriteString(c, text); e != nil {
			t.Fatal(e)
		}
		resp, e := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
		if e != nil || resp.StatusCode != status {
			t.Fatal(resp, e)
		}
		b, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		if e != nil || status == 200 && string(b) != "origin" {
			t.Fatal(string(b), e)
		}
	}
	attempt("GET "+upstream.URL+"/ HTTP/1.1\r\nHost: "+dest.String()+"\r\nProxy-Authorization: secret\r\n\r\n", "GET", 200)
	attempt("POST "+upstream.URL+"/ HTTP/1.1\r\nHost: "+dest.String()+"\r\nContent-Length: 0\r\n\r\n", "POST", 403)
	attempt("GET http://"+bind.String()+"/ HTTP/1.1\r\nHost: "+bind.String()+"\r\n\r\n", "GET", 403)
	c := dial()
	if _, e = io.WriteString(c, "CONNECT "+dest.String()+" HTTP/1.1\r\nHost: "+dest.String()+"\r\n\r\nGET / HTTP/1.1\r\nHost: "+dest.String()+"\r\nConnection: close\r\n\r\n"); e != nil {
		t.Fatal(e)
	}
	br := bufio.NewReader(c)
	resp, e := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if e != nil || resp.StatusCode != 200 {
		t.Fatal(resp, e)
	}
	resp, e = http.ReadResponse(br, &http.Request{Method: "GET"})
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	c.Close()
	if e != nil || string(b) != "origin" {
		t.Fatal(string(b), e)
	}
	// Revoking client enablement prevents new admissions on the same listener.
	off := false
	if _, e = app.Store.UpdateClient(ctx, actor, client.ID, store.ClientUpdate{Enabled: &off}, time.Now()); e != nil {
		t.Fatal(e)
	}
	attempt("GET "+upstream.URL+"/ HTTP/1.1\r\nHost: "+dest.String()+"\r\n\r\n", "GET", 403)
	d.Enabled = false
	if _, e = app.Orchestrator.Apply(ctx, d, 1); e != nil {
		t.Fatal(e)
	}
	if e = app.Plane.Reconcile(ctx); e != nil {
		t.Fatal(e)
	}
	if st, _ := app.Plane.Status("edge"); st.State == "running" {
		t.Fatal("disabled listener still running")
	}
}
