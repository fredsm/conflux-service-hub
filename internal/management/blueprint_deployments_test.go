package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func TestBlueprintDeploymentAPI(t *testing.T) {
	ctx := context.Background()
	db, e := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	now := time.Unix(1700000000, 0)
	if e = db.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	a, e := db.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := security.RandomToken()
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := security.TokenHash(raw)
	if _, e = db.CompleteLogin(ctx, a, "admin-session", hash, now); e != nil {
		t.Fatal(e)
	}
	l := runtime.NewLibrary()
	if e = l.RegisterPipelinePreparation(func(context.Context, string, uint64) (*processing.Plan, error) { return nil, processing.ErrDefinition }); e != nil {
		t.Fatal(e)
	}
	if e = l.RegisterDirect(flux.DirectHandlerType, func(flux.Definition, runtime.PreparedDirect) (runtime.Instance, error) {
		return &managementTestInstance{}, nil
	}); e != nil {
		t.Fatal(e)
	}
	m := orchestrator.New(db, l)
	defer m.Close(ctx)
	h, e := NewHumanAuth(db)
	if e != nil {
		t.Fatal(e)
	}
	h.now = func() time.Time { return now }
	h.AttachOrchestrator(m)
	handler := HandlerWithHumanSecurity("test", db.Health, l.Catalog, m.List, h, m.Events)
	call := func(method, path, body string, authenticated, csrf bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://localhost/management/v1"+path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if authenticated {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: raw})
		}
		if csrf {
			r.Header.Set("X-CSRF-Token", security.CSRFToken(raw))
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d != %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w
	}
	doc := `{"api_version":"conflux/blueprint/v1alpha1","id":"demo","name":"Demo","services":[{"definition":{"apiVersion":"conflux/v1alpha1","id":"hello","name":"Hello","type":"direct-handler","runtime":"embedded","enabled":true,"settings":{"mode":"static","methods":["GET"],"static_format":"text","static_body":"hello"}}}]}`
	call("POST", "/blueprints/import", `{"definition":`+doc+`,"expected_revision":0}`, true, true, 200)
	call("GET", "/blueprints/demo/revisions/1/export", "", true, false, 200)
	req := `{"id":"site","blueprint_id":"demo","blueprint_revision":1}`
	call("POST", "/blueprint-deployments/preview", req, false, false, 401)
	call("POST", "/blueprint-deployments/preview", req, true, false, 403)
	w := call("POST", "/blueprint-deployments/preview", req, true, true, 200)
	var p blueprint.Plan
	if e = json.Unmarshal(w.Body.Bytes(), &p); e != nil || p.Token == "" {
		t.Fatal(e, w.Body.String())
	}
	call("GET", "/fluxes/site-hello", "", true, false, 404)
	body, _ := json.Marshal(map[string]any{"request": p.Request, "token": p.Token})
	call("POST", "/blueprint-deployments/site/instantiate", string(body), true, true, 200)
	call("GET", "/blueprint-deployments/site", "", true, false, 200)
	call("GET", "/blueprint-deployments/site/revisions/1", "", true, false, 200)
	call("GET", "/fluxes/site-hello/blueprint-owner", "", true, false, 200)
	call("POST", "/fluxes/site-hello/enabled", `{"enabled":false,"expected_revision":1}`, true, true, 200)
	call("POST", "/fluxes/site-hello/enabled", `{"enabled":true,"expected_revision":2}`, true, true, 409)
	call("POST", "/blueprint-deployments/site/instantiate", string(body), true, true, 409)
	base := "/blueprint-deployments/site/reconciliation"
	call("GET", base, "", true, false, 200)
	rr := store.ReconcileRequest{ID: "site", ExpectedRevision: 1, Target: &p.Request}
	rawReq, _ := json.Marshal(rr)
	call("POST", base+"/preview", string(rawReq), true, false, 403)
	w = call("POST", base+"/preview", string(rawReq), true, true, 200)
	var plan store.ReconcilePlan
	if e = json.Unmarshal(w.Body.Bytes(), &plan); e != nil || !plan.Blocked {
		t.Fatal(plan, e)
	}
	apply, _ := json.Marshal(map[string]any{"request": rr, "token": plan.Token})
	call("POST", base+"/apply", string(apply), true, true, 409)
	rr.AllowResume = true
	rawReq, _ = json.Marshal(rr)
	w = call("POST", base+"/preview", string(rawReq), true, true, 200)
	if e = json.Unmarshal(w.Body.Bytes(), &plan); e != nil || plan.Blocked || plan.Token == "" {
		t.Fatal(plan, e)
	}
	apply, _ = json.Marshal(map[string]any{"request": rr, "token": plan.Token})
	call("POST", base+"/apply", string(apply), true, true, 200)
	call("POST", base+"/apply", string(apply), true, true, 200)
	call("POST", base+"/recover", `{"flux_id":"site-hello","deployment_revision":1,"flux_revision":3}`, true, true, 409)
	call("POST", base+"/recover", `{"flux_id":"site-hello","deployment_revision":2,"flux_revision":3}`, true, true, 200)
	call("GET", "/blueprint-deployments/site/revisions/2", "", true, false, 200)
	call("GET", "/topology/nodes", "", false, false, 401)
	call("GET", "/topology/nodes", "", true, false, 200)
	node := `{"definition":{"id":"remote-a","name":"Remote A","kind":"remote","enabled":true,"expected_capabilities":[{"type":"direct-handler","runtime":"embedded"}]},"expected_revision":0}`
	call("PUT", "/topology/nodes/remote-a", node, true, false, 403)
	call("PUT", "/topology/nodes/remote-a", node, true, true, 200)
	call("PUT", "/topology/nodes/remote-a", node, true, true, 409)
	call("GET", "/topology/nodes/remote-a/revisions/1", "", true, false, 200)
	call("GET", "/topology/deployments/site", "", true, false, 200)
	call("GET", "/topology/fluxes/site-hello", "", true, false, 200)
	w = call("POST", "/topology/placement/preview", `{"deployment_id":"site","expected_revision":2,"constraints":{}}`, true, true, 200)
	var placement store.PlacementPlan
	if e = json.Unmarshal(w.Body.Bytes(), &placement); e != nil || len(placement.Services) != 1 || placement.Services[0].SelectedNode != "local-core" {
		t.Fatal(placement, e)
	}
	w = call("POST", "/topology/placement/preview", `{"deployment_id":"site","expected_revision":2,"constraints":{"allowed_nodes":["remote-a"]}}`, true, true, 200)
	if e = json.Unmarshal(w.Body.Bytes(), &placement); e != nil || len(placement.Services) != 1 || placement.Services[0].SelectedNode != "" || !strings.Contains(w.Body.String(), `"selected_node":""`) {
		t.Fatal(placement, e)
	}
	call("GET", "/topology/agents", "", false, false, 401)
	call("GET", "/topology/agents", "", true, false, 200)
	call("GET", "/topology/nodes/remote-a/agent-credentials", "", true, false, 200)
	call("POST", "/topology/nodes/remote-a/agent-credentials", `{}`, true, false, 403)
	call("POST", "/topology/nodes/remote-a/agent-credentials", `{}`, true, true, 503)

}
