package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestReleaseDiscoveryPersistence(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	now := time.Unix(1700000000, 0)
	s, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if e = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("discovery-session")}
	if _, e = s.CompleteLogin(ctx, admin, "discovery-session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	r := software.Registry{ID: "manual", Name: "Manual", Provider: software.Manual, Enabled: true}
	if _, e = s.PutSoftwareRegistry(ctx, a, r, 0, now); e != nil {
		t.Fatal(e)
	}
	d := software.Definition{ID: "app", Name: "App", RegistryID: r.ID, RegistryRevision: 1, Enabled: true, Channel: software.Exact, Version: "v1", Trust: software.TrustPolicy{Mode: software.RetainOnly}}
	if _, e = s.PutSoftwareDefinition(ctx, a, d, 0, now); e != nil {
		t.Fatal(e)
	}
	c := software.Candidate{SourceID: "v1", Version: "v1", Assets: []software.AssetCandidate{{ID: "linux", Name: "app-linux-amd64", Platform: software.Platform{OS: "linux", Arch: "amd64"}, Size: 100}}}
	if _, e = s.RegisterSoftwareRelease(ctx, SessionActor{}, d.ID, 1, c, now); !errors.Is(e, ErrDenied) {
		t.Fatal("unauthorized registration", e)
	}
	first, e := s.RegisterSoftwareRelease(ctx, a, d.ID, 1, c, now)
	if e != nil || len(first.Items) != 1 || first.Selected == "" {
		t.Fatal(first, e)
	}
	again, e := s.RegisterSoftwareRelease(ctx, a, d.ID, 1, c, now)
	if e != nil || again.Selected != first.Selected {
		t.Fatal(again, e)
	}
	c.Assets[0].Size++
	next, e := s.RegisterSoftwareRelease(ctx, a, d.ID, 1, c, now)
	if e != nil || next.Selected == first.Selected {
		t.Fatal(next, e)
	}
	rows, e := s.ListSoftwareReleases(ctx, d.ID, 1, "", 20)
	if e != nil || len(rows) != 2 {
		t.Fatal(rows, e)
	}
	var n int
	if e = s.db.QueryRow("SELECT count(*) FROM software_release_artifacts WHERE digest IS NULL").Scan(&n); e != nil || n != 2 {
		t.Fatal(n, e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM software_artifacts").Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	r.Enabled = false
	if _, e = s.PutSoftwareRegistry(ctx, a, r, 1, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RegisterSoftwareRelease(ctx, a, d.ID, 1, c, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale registry admitted", e)
	}
	rows, e = s.ListSoftwareReleases(ctx, d.ID, 1, "", 20)
	if e != nil || len(rows) != 2 {
		t.Fatal("lost history", rows, e)
	}
	r = software.Registry{ID: "https", Name: "Explicit", Provider: software.HTTPS, Endpoint: "https://example.net/app-linux-arm64", Enabled: true}
	if _, e = s.PutSoftwareRegistry(ctx, a, r, 0, now); e != nil {
		t.Fatal(e)
	}
	d.ID = "explicit"
	d.RegistryID = r.ID
	if _, e = s.PutSoftwareDefinition(ctx, a, d, 0, now); e != nil {
		t.Fatal(e)
	}
	clk := func() time.Time { return now }
	if got, e := s.DiscoverSoftware(ctx, nil, a, d.ID, 1, clk); e != nil || len(got.Items) != 1 {
		t.Fatal(got, e)
	}
	if _, e = s.DiscoverSoftware(ctx, nil, a, d.ID, 1, clk); !errors.Is(e, software.ErrBusy) {
		t.Fatal("cooldown missing", e)
	}
}
func TestDiscoveryCredentialAuthorization(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	now := time.Unix(1700000000, 0)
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
	admin, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("discovery-token-session")}
	if _, e = s.CompleteLogin(ctx, admin, "discovery-token-session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	token, e := v.Create(ctx, a, VaultCreate{ID: "release-token", Name: "Release token", Type: "api-token", Value: []byte(`"private-test-token"`)}, now)
	if e != nil {
		t.Fatal(e)
	}
	r := software.Registry{ID: "github", Name: "GitHub", Provider: software.GitHub, Repository: "owner/repo", Enabled: true, Credential: &software.CredentialPin{RecordID: token.ID, Version: 1}}
	if _, e = s.PutSoftwareRegistry(ctx, a, r, 0, now); e != nil {
		t.Fatal(e)
	}
	d := software.Definition{ID: "private", Name: "Private", RegistryID: r.ID, RegistryRevision: 1, Enabled: true, Channel: software.Stable, Trust: software.TrustPolicy{Mode: software.RetainOnly}}
	if _, e = s.PutSoftwareDefinition(ctx, a, d, 0, now); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.metadataToken(ctx, v, a, d.ID, 1, now); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	if e = s.SetSoftwareCredentialGrant(ctx, a, r.ID, 1, true, now); e != nil {
		t.Fatal(e)
	}
	_, secret, e := s.metadataToken(ctx, v, a, d.ID, 1, now)
	defer clear(secret)
	if e != nil || string(secret) != "private-test-token" {
		t.Fatal("authorized credential failed", e)
	}
	if e = s.SetSoftwareCredentialGrant(ctx, a, r.ID, 1, false, now); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.metadataToken(ctx, v, a, d.ID, 1, now); !errors.Is(e, ErrDenied) {
		t.Fatal("revocation failed", e)
	}
	batch := software.Discovery{Candidates: []software.Candidate{{SourceID: "1", Version: "v1", Assets: []software.AssetCandidate{{ID: "2", Name: "app", Size: 1}}}}}
	if _, e = s.persistDiscovery(ctx, a, d.ID, 1, batch, now); !errors.Is(e, ErrDenied) {
		t.Fatal("revoked result persisted", e)
	}
}
