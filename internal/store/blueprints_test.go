package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

func dropSchema20ForTest(t *testing.T, s *Store) {
	t.Helper()
 dropSchema21ForTest(t,s)
	if _, e := s.db.Exec("DROP TABLE blueprint_revisions; DROP TABLE blueprints; DELETE FROM permissions WHERE permission IN ('management.blueprints.read','management.blueprints.write'); DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version=20; PRAGMA user_version=19"); e != nil {
		t.Fatal(e)
	}
}

func TestSchema20MigrationAndBlueprintOwnership(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	s, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	existing := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "one", Name: "Existing", Type: "test", Runtime: flux.Embedded}
	if _, e = s.SaveFlux(ctx, existing, 0); e != nil {
		t.Fatal(e)
	}
	dropSchema20ForTest(t, s)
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
	now := time.Unix(1700000000, 0)
	if e = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("blueprint-session")}
	if _, e = s.CompleteLogin(ctx, admin, "blueprint-session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	d := blueprint.Definition{APIVersion: blueprint.APIVersion, ID: "example", Name: "Example", Services: []blueprint.Service{{Definition: flux.Definition{APIVersion: "conflux/v1alpha1", ID: "one", Name: "One", Type: flux.DirectHandlerType, Runtime: flux.Embedded, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET"],"static_format":"text","static_body":"hello"}`)}}}}
	if _, e = s.PutBlueprint(ctx, SessionActor{}, d, 0, now); e == nil {
		t.Fatal("unauthorized mutation")
	}
	r, e := s.PutBlueprint(ctx, a, d, 0, now)
	if e != nil || r.Revision != 1 {
		t.Fatal(r, e)
	}
	if _, e = s.PutBlueprint(ctx, a, d, 0, now); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	d.Name = "Updated"
	r, e = s.PutBlueprint(ctx, a, d, 1, now)
	if e != nil || r.Revision != 2 {
		t.Fatal(r, e)
	}
	old, e := s.BlueprintRevision(ctx, d.ID, 1)
	if e != nil || old.Definition.Name != "Example" {
		t.Fatal(old, e)
	}
	history, e := s.BlueprintHistory(ctx, d.ID, 1, 10)
	if e != nil || len(history) != 1 || history[0].Revision != 2 {
		t.Fatal(history, e)
	}
	records, e := s.ListBlueprints(ctx, "", 10)
	if e != nil || len(records) != 1 {
		t.Fatal(records, e)
	}
	if _, e = s.PutBlueprint(ctx, a, d, 2, now.Add(6*time.Minute)); !errors.Is(e, ErrReauthenticate) {
		t.Fatal("recent authentication", e)
	}
	actual, e := s.Flux(ctx, "one")
	if e != nil || actual.Revision != 1 || actual.Definition.Name != "Existing" {
		t.Fatal("blueprint changed standalone Flux", actual, e)
	}
	if _, e = s.ManagedDraft(ctx, "one"); !errors.Is(e, ErrNotFound) {
		t.Fatal("unexpected draft", e)
	}
}

func TestSchema20MigrationRollback(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	dropSchema20ForTest(t, s)
	if _, e = s.db.Exec("CREATE TABLE blueprint_revisions(id TEXT)"); e != nil {
		t.Fatal(e)
	}
	if e = s.migrate(ctx); e == nil {
		t.Fatal("migration conflict accepted")
	}
	var ver, n int
	if e = s.db.QueryRow("PRAGMA user_version").Scan(&ver); e != nil || ver != 19 {
		t.Fatal(ver, e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='blueprints'").Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
}
