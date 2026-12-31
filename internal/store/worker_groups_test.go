package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

func TestSchema16PreservesExistingPlacementAndDraftToken(t *testing.T) {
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
	if e = s.SaveDraft(ctx, d, 1); e != nil {
		t.Fatal(e)
	}
	draft, e := s.ManagedDraft(ctx, d.ID)
	if e != nil {
		t.Fatal(e)
	}
	// Reconstruct schema 15 exactly; migration must not reserialize any definition.
	dropSchema17ForTest(t,s)
	if _, e = s.db.Exec("DROP TABLE worker_group_revisions; DROP TABLE worker_groups; DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version=16; PRAGMA user_version=15"); e != nil {
		t.Fatal(e)
	}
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
	actual, e := s.Flux(ctx, d.ID)
	if e != nil || actual.Revision != 1 || actual.Definition.Runtime != flux.Embedded || actual.Definition.WorkerGroup != "" {
		t.Fatal(actual, e)
	}
	hist, e := s.Revision(ctx, d.ID, 1)
	if e != nil || hist.Definition.Runtime != flux.Embedded {
		t.Fatal(hist, e)
	}
	after, e := s.ManagedDraft(ctx, d.ID)
	if e != nil || after.Token != draft.Token {
		t.Fatal(after, e)
	}
	groups, e := s.ListWorkerGroups(ctx, "", 100)
	if e != nil || len(groups) != 0 {
		t.Fatal(groups, e)
	}
}
func TestWorkerGroupsAndStagedPlacement(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	now := time.Unix(1700000000, 0)
	if e = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("session")}
	if _, e = s.CompleteLogin(ctx, admin, "session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	g := flux.WorkerGroup{ID: "api", Name: "API", Enabled: true, MaxFluxes: 4}
	if _, e = s.PutWorkerGroup(ctx, SessionActor{}, g, 0, now); e == nil {
		t.Fatal("unauthorized group saved")
	}
	r, e := s.PutWorkerGroup(ctx, a, g, 0, now)
	if e != nil || r.Revision != 1 {
		t.Fatal(r, e)
	}
	if _, e = s.PutWorkerGroup(ctx, a, g, 0, now); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "worker-draft", Name: "Worker draft", Type: flux.DirectHandlerType, Runtime: flux.SharedWorker, WorkerGroup: g.ID, WorkerGroupRevision: 1, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET"],"static_format":"json","static_body":"{}"}`)}
	draft, e := s.SaveManagedDraft(ctx, a, d, 0, "", now)
	if e != nil || draft.Definition.Runtime != flux.SharedWorker || draft.Definition.WorkerGroupRevision != 1 {
		t.Fatal(draft, e)
	}
	if e = s.ValidateWorkerDraft(ctx, d, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.SaveFlux(ctx, d, 0); !errors.Is(e, flux.ErrPlacement) {
		t.Fatal("worker persisted as desired", e)
	}
	if _, e = s.Flux(ctx, d.ID); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
	g.Name = "New name"
	r, e = s.PutWorkerGroup(ctx, a, g, 1, now)
	if e != nil || r.Revision != 2 {
		t.Fatal(r, e)
	}
	old, e := s.WorkerGroupRevision(ctx, g.ID, 1)
	if e != nil || old.Definition.Name != "API" {
		t.Fatal(old, e)
	}
	if e = s.ValidateWorkerDraft(ctx, d, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale pin", e)
	}
	if _, e = s.SaveManagedDraft(ctx, a, d, 0, draft.Token, now); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	d.WorkerGroupRevision = 2
	if _, e = s.SaveManagedDraft(ctx, a, d, 0, draft.Token, now); e != nil {
		t.Fatal(e)
	}
}
func TestSchema16MigrationRollsBack(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	// Force a conflict with the second DDL statement; the first must roll back.
	dropSchema17ForTest(t,s)
	if _, e = s.db.Exec("DROP TABLE worker_group_revisions; DROP TABLE worker_groups; CREATE TABLE worker_group_revisions (id TEXT); DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version=16; PRAGMA user_version=15"); e != nil {
		t.Fatal(e)
	}
	if e = s.migrate(ctx); e == nil {
		t.Fatal("migration conflict accepted")
	}
	var v, n int
	if e = s.db.QueryRow("PRAGMA user_version").Scan(&v); e != nil || v != 15 {
		t.Fatal(v, e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='worker_groups'").Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
}
