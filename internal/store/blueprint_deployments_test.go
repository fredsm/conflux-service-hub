package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

func dropSchema21ForTest(t *testing.T, s *Store) {
	t.Helper()
	dropSchema22ForTest(t, s)
	if _, e := s.db.Exec("DROP TABLE blueprint_flux_owners; DROP TABLE blueprint_deployment_revisions; DROP TABLE blueprint_deployments; DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version=21; PRAGMA user_version=20"); e != nil {
		t.Fatal(e)
	}
}

func TestSchema21Deployment(t *testing.T) {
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
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("blueprint-deployment")}
	if _, e = s.CompleteLogin(ctx, admin, "blueprint-deployment", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	d := blueprint.Definition{APIVersion: blueprint.APIVersion, ID: "sample", Name: "Sample", Resources: []blueprint.ResourceBinding{{ID: "origin", Kind: "upstream", ResourceID: "target"}}, Services: []blueprint.Service{
		{Definition: flux.Definition{APIVersion: "conflux/v1alpha1", ID: "hello", Name: "Hello", Type: flux.DirectHandlerType, Runtime: flux.Embedded, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET"],"static_format":"text","static_body":"hello"}`)}},
		{Definition: flux.Definition{APIVersion: "conflux/v1alpha1", ID: "proxy", Name: "Proxy", Type: flux.HTTPProxyType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"origin"}, Settings: json.RawMessage(`{"upstream_id":"origin"}`)}, Resources: []string{"origin"}, DependsOn: []string{"hello"}},
	}}
	if _, e = s.PutBlueprint(ctx, a, d, 0, now); e != nil {
		t.Fatal(e)
	}
	dropSchema21ForTest(t, s)
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if _, e = s.Blueprint(ctx, d.ID); e != nil {
		t.Fatal("lost Blueprint", e)
	}
	r := blueprint.ResolveRequest{ID: "site", BlueprintID: d.ID, BlueprintRevision: 1}
	if _, e = s.PreviewBlueprintDeployment(ctx, a, r, now); e == nil {
		t.Fatal("missing dependency approved")
	}
	upstream := connectivity.Definition{ID: "target", Name: "Target", Kind: "upstream", Configuration: connectivity.Configuration{Upstream: &connectivity.Upstream{Origin: "http://example.test", AllowPlainHTTP: true}}}
	if _, e = s.PutConnectivity(ctx, a, upstream, 0, now); e != nil {
		t.Fatal(e)
	}
	p, e := s.PreviewBlueprintDeployment(ctx, a, r, now)
	if e != nil {
		t.Fatal(e)
	}
	if p.Token == "" || len(p.Services) != 2 {
		t.Fatal(p)
	}
	if _, e = s.Flux(ctx, "site-hello"); !errors.Is(e, ErrNotFound) {
		t.Fatal("preview persisted", e)
	}
	upstream.Name = "Updated"
	if _, e = s.PutConnectivity(ctx, a, upstream, 1, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CommitBlueprintDeployment(ctx, a, r, p.Token, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale plan", e)
	}
	if _, e = s.Flux(ctx, "site-hello"); !errors.Is(e, ErrNotFound) {
		t.Fatal("partial commit", e)
	}
	p, e = s.PreviewBlueprintDeployment(ctx, a, r, now)
	if e != nil {
		t.Fatal(e)
	}
	out, e := s.CommitBlueprintDeployment(ctx, a, r, p.Token, now)
	if e != nil || out.Revision != 1 {
		t.Fatal(out, e)
	}
	stored, e := s.BlueprintDeployment(ctx, r.ID)
	if e != nil || stored.Plan.Token != p.Token {
		t.Fatal(stored, e)
	}
	owner, e := s.BlueprintFluxOwner(ctx, "site-hello")
	if e != nil || owner.DeploymentID != "site" || owner.ServiceKey != "hello" {
		t.Fatal(owner, e)
	}
	rec, e := s.Flux(ctx, "site-hello")
	if e != nil {
		t.Fatal(e)
	}
	changed := rec.Definition
	changed.Name = "Unauthorized edit"
	if _, e = s.SaveFluxAuthorized(ctx, a, changed, 1, now); !errors.Is(e, ErrConflict) {
		t.Fatal("managed edit", e)
	}
	if _, e = s.SaveManagedDraft(ctx, a, changed, 1, "", now); !errors.Is(e, ErrConflict) {
		t.Fatal("managed draft", e)
	}
	if e = s.SaveDraft(ctx, changed, 1); !errors.Is(e, ErrConflict) {
		t.Fatal("internal draft", e)
	}
	changed.Enabled = false
	if _, e = s.StopFluxAuthorized(ctx, a, changed, 1, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stop changed other fields", e)
	}
	stop := rec.Definition
	stop.Enabled = false
	if _, e = s.StopFluxAuthorized(ctx, a, stop, 1, now); e != nil {
		t.Fatal("emergency stop", e)
	}
	if _, e = s.SaveFluxAuthorized(ctx, a, rec.Definition, 2, now); !errors.Is(e, ErrConflict) {
		t.Fatal("manual restart", e)
	}
	if _, e = s.CommitBlueprintDeployment(ctx, a, r, p.Token, now); !errors.Is(e, ErrConflict) {
		t.Fatal("duplicate deployment", e)
	}
	upstream.Name = "New generation"
	if _, e = s.PutConnectivity(ctx, a, upstream, 2, now); e != nil {
		t.Fatal(e)
	}
	st, e := s.ReconciliationStatus(ctx, r.ID, now)
	if e != nil || st.Dependencies != "changed" {
		t.Fatal(st, e)
	}
	rr := ReconcileRequest{ID: r.ID, ExpectedRevision: 1, Target: &r, AllowResume: true}
	rp, e := s.PreviewReconciliation(ctx, a, rr, now)
	if e != nil || rp.Blocked || len(rp.Changes) != 2 || rp.Changes[1].Action != "refresh" {
		t.Fatal(rp, e)
	}
	upstream.Name = "Another generation"
	if _, e = s.PutConnectivity(ctx, a, upstream, 3, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CommitReconciliation(ctx, a, rr, rp.Token, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale dependency accepted", e)
	}
	rp, e = s.PreviewReconciliation(ctx, a, rr, now)
	if e != nil || rp.Blocked {
		t.Fatal(rp, e)
	}
	result, e := s.CommitReconciliation(ctx, a, rr, rp.Token, now)
	if e != nil || result.Deployment.Revision != 2 || len(result.Records) != 2 {
		t.Fatal(result, e)
	}
	st, e = s.ReconciliationStatus(ctx, r.ID, now)
	if e != nil || st.Dependencies != "in_sync" {
		t.Fatal(st, e)
	}
}

func TestSchema21MigrationRollback(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	dropSchema21ForTest(t, s)
	if _, e = s.db.Exec("CREATE TABLE blueprint_deployment_revisions(id TEXT)"); e != nil {
		t.Fatal(e)
	}
	if e = s.migrate(ctx); e == nil {
		t.Fatal("migration conflict accepted")
	}
	var n int
	if e = s.db.QueryRow("PRAGMA user_version").Scan(&n); e != nil || n != 20 {
		t.Fatal(n, e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='blueprint_deployments'").Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
}
