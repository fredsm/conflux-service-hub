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

func dropSchema23ForTest(t *testing.T, s *Store) {
	t.Helper()
	dropSchema24ForTest(t, s)
	if _, e := s.db.Exec("DROP TABLE blueprint_reconciliation_receipts; DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version=23; PRAGMA user_version=22"); e != nil {
		t.Fatal(e)
	}
}

func TestReconciliationLifecycle(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	s, e := Open(ctx, path)
	if e != nil {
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
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("reconcile-session")}
	if _, e = s.CompleteLogin(ctx, admin, "reconcile-session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	service := func(id string) blueprint.Service {
		return blueprint.Service{Definition: flux.Definition{APIVersion: "conflux/v1alpha1", ID: id, Name: id, Type: flux.DirectHandlerType, Runtime: flux.Embedded, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET"],"static_format":"text","static_body":"hello"}`)}}
	}
	doc := blueprint.Definition{APIVersion: blueprint.APIVersion, ID: "demo", Name: "Demo", Services: []blueprint.Service{service("one"), service("two")}}
	if _, e = s.PutBlueprint(ctx, a, doc, 0, now); e != nil {
		t.Fatal(e)
	}
	req := blueprint.ResolveRequest{ID: "site", BlueprintID: "demo", BlueprintRevision: 1}
	p, e := s.PreviewBlueprintDeployment(ctx, a, req, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CommitBlueprintDeployment(ctx, a, req, p.Token, now); e != nil {
		t.Fatal(e)
	}
	// Upgrade a real schema-22 deployment without losing its ownership.
	dropSchema23ForTest(t, s)
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	status, e := s.ReconciliationStatus(ctx, "site", now)
	if e != nil || len(status.Members) != 2 || status.Dependencies != "in_sync" {
		t.Fatal(status, e)
	}
	// Add, change and remove a service.
	doc.Services = []blueprint.Service{service("one"), service("three")}
	doc.Services[0].Definition.Name = "Updated"
	if _, e = s.PutBlueprint(ctx, a, doc, 1, now); e != nil {
		t.Fatal(e)
	}
	req.BlueprintRevision = 2
	r := ReconcileRequest{ID: "site", ExpectedRevision: 1, Target: &req}
	plan, e := s.PreviewReconciliation(ctx, a, r, now)
	if e != nil || !plan.Blocked {
		t.Fatal(plan, e)
	}
	if _, e = s.CommitReconciliation(ctx, a, r, plan.Token, now); !errors.Is(e, ErrConflict) {
		t.Fatal("unapproved retirement", e)
	}
	r.AllowRetire = true
	plan, e = s.PreviewReconciliation(ctx, a, r, now)
	if e != nil || plan.Blocked || len(plan.Changes) != 3 {
		t.Fatal(plan, e)
	}
	again, e := s.PreviewReconciliation(ctx, a, r, now)
	if e != nil || again.Token != plan.Token {
		t.Fatal("unstable plan", e)
	}
	if _, e = s.Flux(ctx, "site-three"); !errors.Is(e, ErrNotFound) {
		t.Fatal("preview wrote Flux", e)
	}
	// A safety stop invalidates the preview, including its exact revision.
	rec, e := s.Flux(ctx, "site-one")
	if e != nil {
		t.Fatal(e)
	}
	rec.Definition.Enabled = false
	if _, e = s.StopFluxAuthorized(ctx, a, rec.Definition, rec.Revision, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CommitReconciliation(ctx, a, r, plan.Token, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale plan", e)
	}
	plan, e = s.PreviewReconciliation(ctx, a, r, now)
	if e != nil || !plan.Blocked {
		t.Fatal("unapproved resume", plan, e)
	}
	r.AllowResume = true
	plan, e = s.PreviewReconciliation(ctx, a, r, now)
	if e != nil || plan.Blocked {
		t.Fatal(plan, e)
	}
	out, e := s.CommitReconciliation(ctx, a, r, plan.Token, now)
	if e != nil || out.Deployment.Revision != 2 || len(out.Records) != 3 {
		t.Fatal(out, e)
	}
	replay, e := s.CommitReconciliation(ctx, a, r, plan.Token, now)
	if e != nil || !replay.Replayed || replay.Deployment.Revision != 2 || len(replay.Records) != 0 {
		t.Fatal(replay, e)
	}
	r.AllowResume = false
	if _, e = s.CommitReconciliation(ctx, a, r, plan.Token, now); !errors.Is(e, ErrConflict) {
		t.Fatal("receipt accepted altered request", e)
	}
	if _, e = s.ReconciliationReceipt(ctx, SessionActor{}, r, plan.Token, now); e == nil {
		t.Fatal("unauthenticated receipt")
	}
	two, e := s.Flux(ctx, "site-two")
	if e != nil || two.Definition.Enabled || two.Revision != 2 {
		t.Fatal(two, e)
	}
	owner, e := s.BlueprintFluxOwner(ctx, "site-two")
	if e != nil || owner.DeploymentID != "site" {
		t.Fatal(owner, e)
	}
	status, e = s.ReconciliationStatus(ctx, "site", now)
	if e != nil || len(status.Members) != 3 {
		t.Fatal(status, e)
	}
	for _, v := range status.Members {
		if v.Key == "two" && v.Configuration != "retired" {
			t.Fatal(v)
		}
	}
	// An identical plan is a genuine no-op (no Flux or deployment revision).
	r = ReconcileRequest{ID: "site", ExpectedRevision: 2, Target: &req}
	plan, e = s.PreviewReconciliation(ctx, a, r, now)
	if e != nil || plan.Blocked {
		t.Fatal(plan, e)
	}
	out, e = s.CommitReconciliation(ctx, a, r, plan.Token, now)
	if e != nil || out.Deployment.Revision != 2 || len(out.Records) != 0 {
		t.Fatal(out, e)
	}
	// Rollback uses the historical inputs but revalidates everything today.
	r = ReconcileRequest{ID: "site", ExpectedRevision: 2, RollbackRevision: 1, AllowRetire: true}
	plan, e = s.PreviewReconciliation(ctx, a, r, now)
	if e != nil || !plan.Blocked {
		t.Fatal("retired member needs resume", plan, e)
	}
	r.AllowResume = true
	plan, e = s.PreviewReconciliation(ctx, a, r, now)
	if e != nil || plan.Blocked {
		t.Fatal(plan, e)
	}
	out, e = s.CommitReconciliation(ctx, a, r, plan.Token, now)
	if e != nil || out.Deployment.Revision != 3 || out.Deployment.Plan.Request.BlueprintRevision != 1 {
		t.Fatal(out, e)
	}
	three, e := s.Flux(ctx, "site-three")
	if e != nil || three.Definition.Enabled {
		t.Fatal(three, e)
	}
	two, e = s.Flux(ctx, "site-two")
	if e != nil || !two.Definition.Enabled || two.Revision != 3 {
		t.Fatal(two, e)
	}
	if _, e = s.AuthorizeReconciliationRecovery(ctx, a, "site", "site-two", 2, two.Revision, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale recovery", e)
	}
	if _, e = s.AuthorizeReconciliationRecovery(ctx, a, "site", "site-two", 3, two.Revision, now); e != nil {
		t.Fatal(e)
	}
	// An unrelated Flux/draft cannot be adopted.
	doc.Services = append(doc.Services, service("other"))
	if _, e = s.PutBlueprint(ctx, a, doc, 2, now); e != nil {
		t.Fatal(e)
	}
	other := service("other").Definition
	other.ID = "site-other"
	if _, e = s.SaveFluxAuthorized(ctx, a, other, 0, now); e != nil {
		t.Fatal(e)
	}
	req.BlueprintRevision = 3
	r = ReconcileRequest{ID: "site", ExpectedRevision: 3, Target: &req, AllowResume: true, AllowRetire: true}
	plan, e = s.PreviewReconciliation(ctx, a, r, now)
	if e != nil || !plan.Blocked {
		t.Fatal("collision", plan, e)
	}
	if _, e = s.CommitReconciliation(ctx, a, r, plan.Token, now); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if _, e = s.BlueprintFluxOwner(ctx, other.ID); !errors.Is(e, ErrNotFound) {
		t.Fatal("adopted external Flux", e)
	}
}

func TestSchema23MigrationRollback(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	dropSchema23ForTest(t, s)
	if _, e = s.db.Exec("CREATE TABLE blueprint_reconciliation_receipts(id TEXT)"); e != nil {
		t.Fatal(e)
	}
	if e = s.migrate(ctx); e == nil {
		t.Fatal("migration conflict accepted")
	}
	var n int
	if e = s.db.QueryRow("PRAGMA user_version").Scan(&n); e != nil || n != 22 {
		t.Fatal(n, e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM schema_migrations WHERE version=23").Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
}
