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

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

type managementTestInstance struct{}

func (*managementTestInstance) Start(context.Context) error { return nil }
func (*managementTestInstance) Stop(context.Context) error  { return nil }

func TestFluxManagementDraftLifecycle(t *testing.T) {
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
	c, e := db.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := security.RandomToken()
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := security.TokenHash(raw)
	if _, e = db.CompleteLogin(ctx, c, "admin-session", hash, now); e != nil {
		t.Fatal(e)
	}
	a := store.SessionActor{UserID: c.UserID, TokenHash: hash}
	if _, e = db.CreateUser(ctx, a, "viewer-id", "viewer", security.Viewer, "hash", now); e != nil {
		t.Fatal(e)
	}
	vc, e := db.CredentialByName(ctx, "viewer")
	if e != nil {
		t.Fatal(e)
	}
	viewerRaw, e := security.RandomToken()
	if e != nil {
		t.Fatal(e)
	}
	vh, _ := security.TokenHash(viewerRaw)
	if _, e = db.CompleteLogin(ctx, vc, "viewer-session", vh, now); e != nil {
		t.Fatal(e)
	}
	l := runtime.NewLibrary()
	if e = l.Register(flux.Capability{ID: "test", Name: "Test", Category: "Test"}, func(flux.Definition) (runtime.Instance, error) { return &managementTestInstance{}, nil }); e != nil {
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
	call := func(method, path, body, token string, proof bool, match string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://localhost/management/v1"+path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		}
		if proof {
			r.Header.Set("X-CSRF-Token", security.CSRFToken(token))
		}
		if match != "" {
			r.Header.Set("If-Match", match)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w
	}
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "demo", Name: "Demo", Type: "test", Runtime: flux.Embedded, Enabled: true}
	draftBody := func(token string, base uint64) string {
		b, _ := json.Marshal(map[string]any{"definition": d, "base_revision": base, "expected_token": token})
		return string(b)
	}
	path := "/flux-drafts/demo"
	pipelinePath := "/pipeline-drafts/digest"
	pipelineBody := `{"definition":{"apiVersion":"conflux/pipeline/v1alpha1","id":"digest","name":"Digest","directions":["direct"],"input_format":"bytes","output_format":"text","limits":{"input_bytes":1024,"intermediate_bytes":1024,"output_bytes":128,"duration_millis":1000},"steps":[{"id":"sha","operation":"hash","hash":{"algorithm":"sha256","encoding":"hex"}}]},"base_revision":0,"expected_token":""}`
	call("GET", "/pipeline-operations", "", "", false, "", 401)
	call("GET", "/pipeline-operations", "", viewerRaw, false, "", 200)
	call("PUT", pipelinePath, pipelineBody, viewerRaw, true, "", 403)
	call("PUT", pipelinePath, pipelineBody, raw, false, "", 403)
	pw := call("PUT", pipelinePath, pipelineBody, raw, true, "", 200)
	var pd store.PipelineDraft
	if e = json.Unmarshal(pw.Body.Bytes(), &pd); e != nil || pd.Token == "" {
		t.Fatal("pipeline token")
	}
	call("PUT", pipelinePath, pipelineBody, raw, true, "", 409)
	pt, _ := json.Marshal(map[string]string{"token": pd.Token})
	call("POST", pipelinePath+"/validate", string(pt), raw, true, "", 200)
	call("POST", pipelinePath+"/publish", string(pt), raw, true, "", 200)
	call("GET", "/pipelines/digest/revisions/1", "", viewerRaw, false, "", 200)
	call("GET", "/pipelines/digest/history", "", viewerRaw, false, "", 200)
	call("GET", "/pipelines/digest/revisions/1/consumers", "", viewerRaw, false, "", 200)
	call("PUT", path, draftBody("", 0), "", false, "", 401)
	call("PUT", path, draftBody("", 0), viewerRaw, true, "", 403)
	call("PUT", path, draftBody("", 0), raw, false, "", 403)
	d.Settings = json.RawMessage(`{"password":"not-allowed"}`)
	call("PUT", path, draftBody("", 0), raw, true, "", 400)
	d.Settings = nil
	w := call("PUT", path, draftBody("", 0), raw, true, "", 200)
	var draft store.ManagedDraft
	if e = json.Unmarshal(w.Body.Bytes(), &draft); e != nil || draft.Token == "" {
		t.Fatal("draft token missing")
	}
	call("PUT", path, draftBody("", 0), raw, true, "", 409)
	call("GET", path, "", viewerRaw, false, "", 200)
	call("GET", "/fluxes/demo/http-metrics", "", "", false, "", 401)
	call("GET", "/fluxes/demo/http-metrics", "", viewerRaw, false, "", 404)
	payload := func(token string) string { b, _ := json.Marshal(map[string]string{"token": token}); return string(b) }
	call("POST", path+"/validate", payload(draft.Token), raw, true, "", 200)
	now = now.Add(6 * time.Minute)
	call("POST", path+"/activate", payload(draft.Token), raw, true, "", 403)
	if e = db.Reauthenticate(ctx, a, "hash", now); e != nil {
		t.Fatal(e)
	}
	call("POST", path+"/activate", payload(draft.Token), raw, true, "", 200)
	call("POST", path+"/activate", payload(draft.Token), raw, true, "", 409)
	w = call("GET", "/fluxes/demo", "", raw, false, "", 200)
	if !strings.Contains(w.Body.String(), `"revision":1`) {
		t.Fatal("missing desired revision")
	}
	call("GET", "/fluxes/demo/http-metrics", "", viewerRaw, false, "", 400)
	call("POST", "/fluxes/demo/enabled", `{"enabled":false,"expected_revision":1}`, raw, true, "", 200)
	call("POST", "/fluxes/demo/rollback", `{"target_revision":1,"expected_revision":2}`, raw, true, "", 200)
	w = call("GET", "/fluxes/demo/history?limit=2", "", raw, false, "", 200)
	if !strings.Contains(w.Body.String(), `"next_cursor":"2"`) {
		t.Fatal("missing history cursor")
	}
	call("DELETE", path, "", raw, true, strings.Repeat("0", 64), 409)
	call("DELETE", path, "", raw, true, draft.Token, 204)
	call("GET", path, "", raw, false, "", 404)
	d.ID = "unavailable"
	d.Type = "cdn"
	w = call("PUT", "/flux-drafts/unavailable", draftBody("", 0), raw, true, "", 200)
	if e = json.Unmarshal(w.Body.Bytes(), &draft); e != nil {
		t.Fatal(e)
	}
	call("POST", "/flux-drafts/unavailable/activate", payload(draft.Token), raw, true, "", 400)
	call("GET", "/fluxes/unavailable", "", raw, false, "", 404)
 groupPath:="/worker-groups/api"
 groupBody:=`{"definition":{"id":"api","name":"API","enabled":true,"max_fluxes":4,"memory_bytes":134217728,"cpu_quota_percent":100},"expected_revision":0}`
 call("GET","/worker-diagnostics","", "",false,"",401)
 diag:=call("GET","/worker-diagnostics","",viewerRaw,false,"",200)
 if !strings.Contains(diag.Body.String(),`"execution_available":false`)||!strings.Contains(diag.Body.String(),`"workers":[]`)||strings.Contains(diag.Body.String(),`"socket"`){t.Fatal(diag.Body.String())}
 call("POST","/worker-diagnostics","{}",raw,true,"",405)
 call("GET","/worker-groups","", "",false,"",401)
 call("GET","/worker-groups","",viewerRaw,false,"",200)
 call("PUT",groupPath,groupBody,viewerRaw,true,"",403)
 call("PUT",groupPath,groupBody,raw,false,"",403)
 call("PUT",groupPath,groupBody,raw,true,"",200)
 call("PUT",groupPath,groupBody,raw,true,"",409)
 call("GET",groupPath+"/revisions/1","",viewerRaw,false,"",200)
 d=flux.Definition{APIVersion:"conflux/v1alpha1",ID:"worker",Name:"Worker",Type:flux.DirectHandlerType,Enabled:true,Runtime:flux.SharedWorker,WorkerGroup:"api",WorkerGroupRevision:1,Settings:json.RawMessage(`{"mode":"static","methods":["GET"],"static_format":"json","static_body":"{}"}`)}
 w=call("PUT","/flux-drafts/worker",draftBody("",0),raw,true,"",200)
 if e=json.Unmarshal(w.Body.Bytes(),&draft);e!=nil||draft.Definition.WorkerGroup!="api"||draft.Definition.Runtime!=flux.SharedWorker||len(draft.Definition.Settings)==0{t.Fatal(draft,e)}
 w=call("POST","/flux-drafts/worker/validate",payload(draft.Token),raw,true,"",200)
 if !strings.Contains(w.Body.String(),`"configuration_valid":true`)||!strings.Contains(w.Body.String(),`"activatable":false`)||!strings.Contains(w.Body.String(),`"supported_execution":true`)||!strings.Contains(w.Body.String(),`"worker_group_revision":1`){t.Fatal(w.Body.String())}
 call("POST","/flux-drafts/worker/activate",payload(draft.Token),raw,true,"",400)
 call("GET","/fluxes/worker","",raw,false,"",404)
}
func TestManagementUIAssets(t *testing.T) {
	handler := Handler("test")
	for _, p := range []string{"/", "/ui/react.js", "/ui/react-dom.js", "/ui/app.js", "/ui/pipelines.js", "/ui/workers.js", "/ui/style.css", "/ui/react.LICENSE.txt"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 200 || w.Body.Len() == 0 {
			t.Fatalf("asset %s: %d", p, w.Code)
		}
		if w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing asset headers: %s", p)
		}
	}
}
