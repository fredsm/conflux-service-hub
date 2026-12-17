package store

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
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
