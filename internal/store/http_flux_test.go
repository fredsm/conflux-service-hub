package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/testutil"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestHTTPDependencyPreparationAndScopedClient(t *testing.T) {
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	path := filepath.Join(t.TempDir(), "db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v, err := OpenVault(ctx, s, vault.NewKeyring(vault.DefaultKeyDir(path)), now)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	cred, err := s.CredentialByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	a := SessionActor{UserID: cred.UserID, TokenHash: []byte("admin-session")}
	if _, err = s.CompleteLogin(ctx, cred, "session", a.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	put := func(id, origin string) {
		t.Helper()
		d := connectivity.Definition{ID: id, Name: id, Kind: connectivity.UpstreamKind, Configuration: connectivity.Configuration{Upstream: &connectivity.Upstream{Origin: origin, AllowPlainHTTP: true, AllowedCIDRs: []string{"192.168.77.0/24"}}}}
		if _, e := v.PutConnectivity(ctx, a, d, 0, now); e != nil {
			t.Fatal(e)
		}
	}
	put("upstream", "http://192.168.77.1:8080")
	put("other", "http://192.168.77.2:8080")
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "proxy", Name: "Proxy", Type: flux.HTTPProxyType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"upstream"}, Settings: json.RawMessage(`{"upstream_id":"upstream"}`)}
	if _, err = s.SaveManagedDraft(ctx, a, d, 0, "", now); err != nil {
		t.Fatal(err)
	}
	if revision, err := v.PrepareHTTPDependencies(ctx, d, nil, now); err != nil || revision != 1 {
		t.Fatalf("prepare %d %v", revision, err)
	}
	protected := []netip.AddrPort{netip.MustParseAddrPort("192.168.77.1:8080")}
	if _, err = v.PrepareHTTPDependencies(ctx, d, protected, now); err == nil {
		t.Fatal("protected origin preview accepted")
	}
	if _, err = v.BuildFluxUpstreamClient(ctx, d.ID, 1, "upstream", "GET", nil, now); err == nil {
		t.Fatal("draft acquired a client")
	}
	// A desired record is not created by the HTTP draft workflow at this
	// stage; directly persist one solely to exercise the future engine guard.
	if _, err = s.SaveFlux(ctx, d, 0); err != nil {
		t.Fatal(err)
	}
	client, err := v.BuildFluxUpstreamClient(ctx, d.ID, 1, "upstream", "GET", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	client.CloseIdleConnections()
	for _, c := range []struct {
		rev        uint64
		id, method string
	}{{2, "upstream", "GET"}, {1, "other", "GET"}, {1, "upstream", "POST"}} {
		if _, err = v.BuildFluxUpstreamClient(ctx, d.ID, c.rev, c.id, c.method, nil, now); err == nil {
			t.Fatalf("invalid scope accepted: %+v", c)
		}
	}
	d.Enabled = false
	if _, err = s.SaveFlux(ctx, d, 1); err != nil {
		t.Fatal(err)
	}
	if _, err = v.BuildFluxUpstreamClient(ctx, d.ID, 2, "upstream", "GET", nil, now); err == nil {
		t.Fatal("disabled Flux acquired a client")
	}
}

func TestLiveVaultCredentialScope(t *testing.T) {
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	path := filepath.Join(t.TempDir(), "db")
	s, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	v, e := OpenVault(ctx, s, vault.NewKeyring(vault.DefaultKeyDir(path)), now)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	cred, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	a := SessionActor{UserID: cred.UserID, TokenHash: []byte("admin-session")}
	if _, e = s.CompleteLogin(ctx, cred, "session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	ca := testutil.NewCA(t, now, "Test root")
	cert, key := ca.Issue(t, now, x509.ExtKeyUsageServerAuth, "127.0.0.1", now.Add(time.Hour))
	pair, e := tls.X509KeyPair([]byte(cert), []byte(key))
	if e != nil {
		t.Fatal(e)
	}
	var last atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last.Store(r.Header.Get("Authorization"))
		w.WriteHeader(204)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	if _, e = v.Create(ctx, a, VaultCreate{ID: "ca", Name: "CA", Type: "certificate", Value: testutil.StringJSON(t, ca.PEM)}, now); e != nil {
		t.Fatal(e)
	}
	rec, e := v.Create(ctx, a, VaultCreate{ID: "token", Name: "Token", Type: "api-token", Value: json.RawMessage(`"initial-test-token"`)}, now)
	if e != nil {
		t.Fatal(e)
	}
	put := func(d connectivity.Definition) {
		t.Helper()
		if _, e := v.PutConnectivity(ctx, a, d, 0, now); e != nil {
			t.Fatal(e)
		}
	}
	put(connectivity.Definition{ID: "trust", Name: "Trust", Kind: connectivity.TrustKind, Configuration: connectivity.Configuration{Trust: &connectivity.TrustProfile{Mode: "custom", Authorities: []connectivity.VaultVersionRef{{Ref: "vault://ca", Version: 1}}}}})
	put(connectivity.Definition{ID: "origin", Name: "Origin", Kind: connectivity.UpstreamKind, Configuration: connectivity.Configuration{Upstream: &connectivity.Upstream{Origin: srv.URL, TrustProfileID: "trust", AllowLoopback: true, AllowedCIDRs: []string{"127.0.0.1/32"}}}})
	put(connectivity.Definition{ID: "plain", Name: "Plain", Kind: connectivity.UpstreamKind, Configuration: connectivity.Configuration{Upstream: &connectivity.Upstream{Origin: "http://127.0.0.1:19445", AllowPlainHTTP: true, AllowLoopback: true, AllowedCIDRs: []string{"127.0.0.1/32"}}}})
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "relay", Name: "Relay", Type: flux.APIRelayType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"origin"}, SecretRefs: []string{"vault://token"}, Settings: json.RawMessage(`{"upstream_id":"origin","methods":["GET"],"upstream_path":"/api","auth_mode":"bearer","auth_ref":"vault://token"}`)}
	if _, e = v.PrepareHTTPDependencies(ctx, d, nil, now); e == nil {
		t.Fatal("missing grant accepted")
	}
	if e = v.SetGrant(ctx, a, rec.ID, d.ID, true, now); e != nil {
		t.Fatal(e)
	}
	plain := d
	plain.ResourceRefs = []string{"plain"}
	plain.Settings = json.RawMessage(`{"upstream_id":"plain","methods":["GET"],"upstream_path":"/api","auth_mode":"bearer","auth_ref":"vault://token"}`)
	if _, e = v.PrepareHTTPDependencies(ctx, plain, nil, now); e == nil {
		t.Fatal("plaintext credential allowed")
	}
	if _, e = v.PrepareHTTPDependencies(ctx, d, nil, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.SaveFlux(ctx, d, 0); e != nil {
		t.Fatal(e)
	}
	get := func(want string) {
		t.Helper()
		client, origin, e := v.BuildFluxUpstreamSnapshot(ctx, d.ID, 1, "origin", "GET", nil, now)
		if e != nil {
			t.Fatal(e)
		}
		defer client.CloseIdleConnections()
		resp, e := client.Get(origin.String() + "/api")
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode != 204 || last.Load() != want || resp.Request.Header.Get("Authorization") != "" {
			t.Fatal("credential injection or isolation failed")
		}
		if resp, e = client.Get(origin.String() + "/api"); e == nil {
			resp.Body.Close()
			t.Fatal("credential snapshot reused")
		}
	}
	get("Bearer initial-test-token")
	rec, e = v.Rotate(ctx, a, rec.ID, rec.Revision, []byte(`"rotated-test-token"`), now)
	if e != nil {
		t.Fatal(e)
	}
	get("Bearer rotated-test-token")
	if e = v.SetGrant(ctx, a, rec.ID, d.ID, false, now); e != nil {
		t.Fatal(e)
	}
	if _, e = v.BuildFluxUpstreamClient(ctx, d.ID, 1, "origin", "GET", nil, now); e == nil {
		t.Fatal("revoked grant accepted")
	}
	d.Enabled = false
	if _, e = s.SaveFlux(ctx, d, 1); e != nil {
		t.Fatal("cannot disable after revocation", e)
	}
	d.Enabled = true
	if _, e = s.SaveFlux(ctx, d, 2); e == nil {
		t.Fatal("re-enabled after revocation")
	}
}
func TestCredentialHeaderModes(t *testing.T) {
	for _, v := range []struct{ mode, header, raw, name, want string }{
		{"basic", "", `{"username":"fred","password":"test"}`, "Authorization", "Basic ZnJlZDp0ZXN0"},
		{"bearer", "", `"test-token"`, "Authorization", "Bearer test-token"},
		{"api-key", "X-Private-Key", `"test-key"`, "X-Private-Key", "test-key"},
	} {
		name, b, e := credentialHeader(flux.HTTPSettings{AuthMode: v.mode, AuthHeader: v.header}, []byte(v.raw))
		if e != nil || name != v.name || string(b) != v.want {
			t.Fatal("wrong credential header")
		}
		clear(b)
	}
	for _, raw := range []string{`"a\nb"`, `"bad token"`, `" bad"`} {
		if _, _, e := credentialHeader(flux.HTTPSettings{AuthMode: "bearer"}, []byte(raw)); e == nil {
			t.Fatal("unsafe bearer accepted")
		}
	}
}
