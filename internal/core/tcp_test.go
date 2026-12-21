package core

import (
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
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestEmbeddedTCPProxy(t *testing.T) {
	t.Run("plain", func(t *testing.T) { testTCPProxy(t, false, false) })
	t.Run("mutual_tls_termination", func(t *testing.T) { testTCPProxy(t, true, false) })
}
func testTCPProxy(t *testing.T, mutual, independent bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	target, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer target.Close()
	targetAddr := target.Addr().(*net.TCPAddr).AddrPort()
	free, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := free.Addr().(*net.TCPAddr).AddrPort()
	free.Close()
	if bind.Port() == 8443 || bind.Port() == 8444 || targetAddr.Port() == 8443 || targetAddr.Port() == 8444 {
		t.Skip("reserved ephemeral port")
	}
	path := filepath.Join(t.TempDir(), "db")
	app, e := OpenWithTCP(ctx, path, vault.DefaultKeyDir(path), nil, nil, nil, false, nil, nil, []netip.AddrPort{bind})
	if e != nil {
		t.Fatal(e)
	}
	defer app.Close()
	if independent {
		if e = app.EnableIndependentIngress(); e != nil {
			t.Fatal(e)
		}
	}
	now := time.Now()
	if e = app.Store.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := app.Store.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	actor := store.SessionActor{UserID: admin.UserID, TokenHash: []byte("tcp-session")}
	if _, e = app.Store.CompleteLogin(ctx, admin, "tcp-session", actor.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	l := connectivity.Definition{ID: "edge", Name: "Edge", Kind: connectivity.ListenerKind, Configuration: connectivity.Configuration{Listener: &connectivity.Listener{Address: bind.String(), Protocol: "tcp", Enabled: true, Network: &connectivity.NetworkListener{FluxID: "tcp-example", SourceCIDRs: []string{"127.0.0.1/32"}}}}}
	ep := connectivity.Definition{ID: "target", Name: "Target", Kind: connectivity.NetworkEndpointKind, Configuration: connectivity.Configuration{NetworkEndpoint: &connectivity.NetworkEndpoint{Protocol: "tcp", Host: "127.0.0.1", Port: targetAddr.Port()}}}
	policy := connectivity.Definition{ID: "policy", Name: "Policy", Kind: connectivity.DestinationPolicyKind, Configuration: connectivity.Configuration{DestinationPolicy: &connectivity.DestinationPolicy{AllowedHosts: []string{"127.0.0.1"}, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowedPorts: []uint16{targetAddr.Port()}, AllowLoopback: true}}}
	var clientTLS *tls.Config
	if mutual {
		ca := testutil.NewCA(t, now, "TCP CA")
		sc, sk := ca.Issue(t, now, x509.ExtKeyUsageServerAuth, "127.0.0.1", now.Add(time.Hour))
		cc, ck := ca.Issue(t, now, x509.ExtKeyUsageClientAuth, "tcp-client", now.Add(time.Hour))
		for _, v := range []store.VaultCreate{{ID: "ca", Type: "certificate", Name: "CA", Value: testutil.StringJSON(t, ca.PEM)}, {ID: "keypair", Type: "tls-keypair", Name: "Keypair", Value: testutil.PairJSON(t, sc, sk)}} {
			if _, e = app.Vault.Create(ctx, actor, v, now); e != nil {
				t.Fatal(e)
			}
		}
		for _, r := range []connectivity.Definition{
			{ID: "trust", Name: "Trust", Kind: connectivity.TrustKind, Configuration: connectivity.Configuration{Trust: &connectivity.TrustProfile{Mode: "custom", Authorities: []connectivity.VaultVersionRef{{Ref: "vault://ca", Version: 1}}}}},
			{ID: "server-cert", Name: "Cert", Kind: connectivity.CertificateKind, Configuration: connectivity.Configuration{Certificate: &connectivity.CertificateProfile{Material: connectivity.VaultVersionRef{Ref: "vault://keypair", Version: 1}, TrustProfileID: "trust", Usage: "server", Names: []string{"127.0.0.1"}}}},
		} {
			if _, e = app.Vault.PutConnectivity(ctx, actor, r, 0, now); e != nil {
				t.Fatal(e)
			}
		}
		l.Listener.CertificateProfileID = "server-cert"
		l.Listener.ClientTrustProfileID = "trust"
		id, e := app.Store.CreateClient(ctx, actor, "client", "Client", "", now)
		if e != nil {
			t.Fatal(e)
		}
		on := true
		if _, e = app.Store.UpdateClient(ctx, actor, id.ID, store.ClientUpdate{Enabled: &on}, now); e != nil {
			t.Fatal(e)
		}
		scope := security.Scope{Resource: "flux:tcp-example", Action: "connect"}
		if _, e = app.Vault.EnrollClientCertificate(ctx, actor, id.ID, store.ClientCertificateEnrollment{Label: "client", TrustProfileID: "trust", CertificatePEM: cc, Scopes: []security.Scope{scope}}, time.Hour, now); e != nil {
			t.Fatal(e)
		}
		if _, e = app.Store.PutPolicy(ctx, actor, "allow", store.PolicyChange{ClientID: id.ID, Enabled: true, PolicyDefinition: security.PolicyDefinition{Name: "TCP", Rules: []security.Rule{{Effect: "allow", Scope: scope, Methods: []string{security.TCPConnectMethod}}}}}, now); e != nil {
			t.Fatal(e)
		}
		pair, e := tls.X509KeyPair([]byte(cc), []byte(ck))
		if e != nil {
			t.Fatal(e)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(ca.PEM)) {
			t.Fatal("CA")
		}
		clientTLS = &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	}
	for _, r := range []connectivity.Definition{l, ep, policy} {
		if _, e = app.Vault.PutConnectivity(ctx, actor, r, 0, now); e != nil {
			t.Fatal(r.ID, e)
		}
	}
	if e = app.Plane.Reconcile(ctx); e != nil {
		t.Fatal(e)
	}
	if st, _ := app.Plane.Status("edge"); st.State == "running" {
		t.Fatal("no Flux but listener opened")
	}
	cfg := flux.NetworkSettings{ListenerID: "edge", EndpointID: "target", DestinationPolicyID: "policy", TLSMode: "plain", ConnectTimeoutSeconds: 2, IdleSeconds: 5, MaxDurationSeconds: 10, MaxSessions: 4, MaxBytesPerSession: 1024}
	if mutual {
		cfg.TLSMode = "terminate"
	}
	raw, _ := json.Marshal(cfg)
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "tcp-example", Name: "TCP example", Type: flux.TCPProxyType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"edge", "target", "policy"}, Settings: raw}
	if _, e = app.Orchestrator.Apply(ctx, d, 0); e != nil {
		t.Fatal(e)
	}
	if e = app.Plane.Reconcile(ctx); e != nil {
		t.Fatal(e)
	}
	if st, _ := app.Plane.Status("edge"); st.State != "running" || (independent && st.Ownership != "independent") {
		t.Fatal(st)
	}
	target.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	remoteResult := make(chan error, 1)
	go func() {
		c, e := target.Accept()
		if e != nil {
			remoteResult <- e
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		b, e := io.ReadAll(c)
		if e == nil {
			_, e = c.Write(b)
		}
		remoteResult <- e
	}()
	rawConn, e := net.DialTCP("tcp4", nil, net.TCPAddrFromAddrPort(bind))
	if e != nil {
		t.Fatal(e)
	}
	var client net.Conn = rawConn
	defer rawConn.Close()
	rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	if mutual {
		sec := tls.Client(rawConn, clientTLS)
		if e = sec.HandshakeContext(ctx); e != nil {
			t.Fatal(e)
		}
		client = sec
		defer sec.Close()
	}
	if _, e = client.Write([]byte("tcp round trip")); e != nil {
		t.Fatal(e)
	}
	if e = client.(interface{ CloseWrite() error }).CloseWrite(); e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(client)
	if e != nil || string(b) != "tcp round trip" {
		t.Fatal(string(b), e)
	}
	if e = <-remoteResult; e != nil {
		t.Fatal(e)
	}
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
