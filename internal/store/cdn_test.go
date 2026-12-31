package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

func TestSchema14CDNRegistryMigration(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "db")
	s, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	if err = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	c, err := s.CredentialByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	a := SessionActor{UserID: c.UserID, TokenHash: []byte("session-hash")}
	if _, err = s.CompleteLogin(ctx, c, "session", a.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	root := connectivity.Definition{ID: "maps-root", Name: "Maps", Kind: connectivity.StorageKind, Configuration: connectivity.Configuration{Storage: &connectivity.Storage{Root: "/srv/maps"}}}
	if _, err = s.PutConnectivity(ctx, a, root, 0, now); err != nil {
		t.Fatal(err)
	}
	dropSchema17ForTest(t,s)
	if _, err = s.db.Exec("DROP TABLE worker_group_revisions; DROP TABLE worker_groups; DROP TABLE webdav_locks; DROP TABLE webdav_properties; DROP TABLE client_ssh_keys; DROP TABLE file_mutation_journal; DROP TABLE file_transfer_reservations; DROP TABLE file_client_quota_usage; DROP TABLE file_quota_usage; DROP TABLE file_upload_sessions; DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=14; PRAGMA user_version=13"); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Health(ctx); err != nil {
		t.Fatal(err)
	}
	r, err := s.Connectivity(ctx, root.ID)
	if err != nil || r.Revision != 1 || r.Definition.Storage.Mode() != connectivity.StorageLocal {
		t.Fatalf("legacy storage lost: %+v %v", r, err)
	}
	policy := connectivity.Definition{ID: "map-cache", Name: "Cache", Kind: connectivity.CachePolicyKind, Configuration: connectivity.Configuration{CachePolicy: &connectivity.CachePolicy{Mode: connectivity.CacheDisk, MaxBytes: 1 << 30, MaxObjectBytes: 64 << 20, DefaultTTLSeconds: 60, MaxTTLSeconds: 3600}}}
	if _, err = s.PutConnectivity(ctx, SessionActor{}, policy, 0, now); !errors.Is(err, ErrDenied) {
		t.Fatalf("anonymous policy creation: %v", err)
	}
	if _, err = s.PutConnectivity(ctx, a, policy, 0, now); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Resource(ctx, policy.ID); err != nil {
		t.Fatal(err)
	}
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "maps", Name: "Maps", Type: flux.CDNType, Runtime: flux.Embedded, ResourceRefs: []string{root.ID, policy.ID}, Settings: json.RawMessage(`{"sources":[{"kind":"local","resource_id":"maps-root"}],"cache_policy_id":"map-cache"}`)}
	draft, err := s.SaveManagedDraft(ctx, a, d, 0, "", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SaveManagedDraft(ctx, a, d, 0, "", now); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale draft token: %v", err)
	}
	if err = s.DeleteConnectivity(ctx, a, policy.ID, 1, now); !errors.Is(err, connectivity.ErrConflict) {
		t.Fatalf("deleted referenced cache policy: %v", err)
	}
	d.Settings = json.RawMessage(`{"sources":[{"kind":"remote","resource_id":"maps-root"}],"cache_policy_id":"map-cache"}`)
	if _, err = s.SaveManagedDraft(ctx, a, d, 0, draft.Token, now); !errors.Is(err, connectivity.ErrReference) {
		t.Fatalf("accepted wrong resource kind: %v", err)
	}
}
