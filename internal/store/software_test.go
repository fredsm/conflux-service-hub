package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

// Older migration fixtures reconstruct real pre-17 schemas by removing the
// new empty tables in dependency order, rather than retaining future DDL.
func dropSchema17ForTest(t *testing.T, s *Store) {
	t.Helper()
	dropSchema20ForTest(t,s)
	for _, table := range []string{"software_operations", "software_jobs", "software_deployment_observations", "software_deployment_revisions", "software_deployments", "software_publications", "software_verifications", "software_release_artifacts", "software_artifacts", "software_releases", "software_vault_grants", "software_definition_revisions", "software_definitions", "software_registry_revisions", "software_registries", "software_retention_policies"} {
		if _, e := s.db.Exec("DROP TABLE " + table); e != nil {
			t.Fatal(table, e)
		}
	}
	if _, e := s.db.Exec("DELETE FROM permissions WHERE permission IN ('management.software.read','management.software.registry.write','management.software.trust.write','management.software.release.acquire','management.software.artifact.publish','management.software.deployment.execute','management.software.deployment.rollback'); DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=17; PRAGMA user_version=16"); e != nil {
		t.Fatal(e)
	}
}
func TestSchema17Migration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	s, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "existing", Name: "Existing", Type: "test", Runtime: flux.Embedded}
	if _, e = s.SaveFlux(ctx, d, 0); e != nil {
		t.Fatal(e)
	}
	dropSchema17ForTest(t, s)
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if e = s.Health(ctx); e != nil {
		t.Fatal(e)
	}
	r, e := s.Flux(ctx, d.ID)
	if e != nil || r.Revision != 1 || r.Definition.ID != d.ID {
		t.Fatal(r, e)
	}
	if got, e := s.ListSoftwareRegistries(ctx, "", 10); e != nil || len(got) != 0 {
		t.Fatal(got, e)
	}
	dropSchema17ForTest(t, s)
	if _, e = s.db.Exec("CREATE TABLE software_registry_revisions(id TEXT)"); e != nil {
		t.Fatal(e)
	}
	if e = s.migrate(ctx); e == nil {
		t.Fatal("conflicting migration succeeded")
	}
	var version, n int
	if e = s.db.QueryRow("PRAGMA user_version").Scan(&version); e != nil || version != 16 {
		t.Fatal(version, e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='software_registries'").Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
}
func TestSoftwareRevisionAndCredentialBoundary(t *testing.T) {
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
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("software-session")}
	if _, e = s.CompleteLogin(ctx, admin, "software-session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	token, e := v.Create(ctx, a, VaultCreate{ID: "registry-token", Name: "Registry token", Type: "api-token", Value: []byte(`"not-a-real-token"`)}, now)
	if e != nil {
		t.Fatal(e)
	}
	r := software.Registry{ID: "github", Name: "GitHub", Provider: software.GitHub, Repository: "owner/repo", Enabled: true, Credential: &software.CredentialPin{RecordID: token.ID, Version: 1}}
	if _, e = s.PutSoftwareRegistry(ctx, SessionActor{}, r, 0, now); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	if _, e = s.PutSoftwareRegistry(ctx, a, r, 0, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.PutSoftwareRegistry(ctx, a, r, 0, now); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if e = s.SetSoftwareCredentialGrant(ctx, a, r.ID, 1, true, now); e != nil {
		t.Fatal(e)
	}
	if _, e = v.Resolve(ctx, security.Principal{Kind: security.Flux, ID: r.ID}, "vault://"+token.ID, now); !errors.Is(e, ErrDenied) {
		t.Fatal("software grant usable as Flux grant", e)
	}
	d := software.Definition{ID: "app", Name: "App", RegistryID: r.ID, RegistryRevision: 1, Channel: software.Stable, Trust: software.TrustPolicy{Mode: software.RetainOnly}}
	if _, e = s.PutSoftwareDefinition(ctx, a, d, 0, now); e != nil {
		t.Fatal(e)
	}
	r.Name = "Updated"
	if _, e = s.PutSoftwareRegistry(ctx, a, r, 1, now); e != nil {
		t.Fatal(e)
	}
	if old, e := s.SoftwareRegistry(ctx, r.ID, 1); e != nil || old.Definition.Name != "GitHub" {
		t.Fatal(old, e)
	}
	if _, e = s.PutSoftwareDefinition(ctx, a, d, 1, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale pin", e)
	}
	if e = s.SetSoftwareCredentialGrant(ctx, a, r.ID, 1, true, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale grant", e)
	}
	if e = s.SetSoftwareCredentialGrant(ctx, a, r.ID, 1, false, now); e != nil {
		t.Fatal(e)
	}
	d.RegistryRevision = 2
	if _, e = s.PutSoftwareDefinition(ctx, a, d, 1, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.PutSoftwareRegistry(ctx, a, r, 2, now.Add(6*time.Minute)); !errors.Is(e, ErrReauthenticate) {
		t.Fatal("recent auth", e)
	}
	disabled := false
	token, e = v.Update(ctx, a, token.ID, VaultUpdate{ExpectedRevision: token.Revision, Enabled: &disabled}, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.SetSoftwareCredentialGrant(ctx, a, r.ID, 2, true, now); !errors.Is(e, software.ErrInvalid) {
		t.Fatal("disabled credential", e)
	}
	if e = v.Delete(ctx, a, token.ID, token.Revision, now); !errors.Is(e, ErrVaultConflict) {
		t.Fatal("history reference deleted", e)
	}
	var count int
	if e = s.db.QueryRow("SELECT count(*) FROM software_jobs").Scan(&count); e != nil || count != 0 {
		t.Fatal(count, e)
	}
}
