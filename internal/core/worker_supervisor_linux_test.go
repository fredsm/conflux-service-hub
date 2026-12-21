//go:build linux

package core

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/ingress"
	"github.com/fredsm/conflux-service-hub/internal/workerproc"
)

func TestCoreOwnsOptInWorkerSupervisor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("unprivileged Core required")
	}
	ctx := context.Background()
	dir, e := os.MkdirTemp("", "cfx-core-worker-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(dir)
	path := filepath.Join(dir, "w.sock")
	a, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	closed := false
	defer func() {
		if !closed {
			_ = a.Close()
		}
	}()
	if a.workerSupervisor != nil {
		t.Fatal("worker supervisor started by default")
	}
	if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("unexpected socket", e)
	}
	s, e := a.OpenWorkerSupervisor(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	if len(s.List()) != 0 {
		t.Fatal("unexpected workers")
	}
	if _, e = a.OpenWorkerSupervisor(ctx, path); !errors.Is(e, workerproc.ErrConflict) {
		t.Fatal("duplicate supervisor", e)
	}
	e = a.Close()
	closed = true
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("worker socket remained", e)
	}
	if _, e = a.OpenWorkerSupervisor(ctx, path); !errors.Is(e, workerproc.ErrConflict) {
		t.Fatal("supervisor reopened after close", e)
	}
}

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == ingress.ChildArgument {
		if ingress.RunChild() != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) == 2 && os.Args[1] == workerproc.ChildArgument {
		if workerproc.RunChild() != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
func TestCoreWorkerDispatchAndPlacement(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("unprivileged service identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dir, e := os.MkdirTemp("", "cfx-worker-e2e-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(dir)
	app, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer app.Close()
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "static", Name: "Static", Type: flux.DirectHandlerType, Runtime: flux.DedicatedWorker, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET","HEAD"],"static_format":"text","static_body":"worker response"}`)}
	if _, e = app.Orchestrator.Apply(ctx, d, 0); e == nil {
		t.Fatal("worker activated without opt-in")
	}
	supervisor, e := app.OpenWorkerSupervisor(ctx, filepath.Join(dir, "w.sock"))
	if e != nil {
		t.Fatal(e)
	}
	rec, e := app.Orchestrator.Apply(ctx, d, 0)
	if e != nil {
		t.Fatal(rec, e, supervisor.List())
	}
	dispatch := func(id string, rev uint64, method string, admit bool) (bool, *httptest.ResponseRecorder) {
		req := httptest.NewRequest(method, "/test", nil)
		if admit {
			admitted := runtime.WithAdmittedRoute(req.Context(), connectivity.Route{FluxID: id, PathPrefix: "/", Action: "invoke"})
			req = req.WithContext(runtime.WithWorkerHTTPAdmission(admitted, runtime.WorkerHTTPAdmission{Lease: runtime.HTTPLease{FluxID: id, Revision: rev}, Route: connectivity.Route{FluxID: id, PathPrefix: "/", Action: "invoke"}, Method: method, Path: "/test", Recheck: func(call context.Context) error { _, e := app.Store.CheckWorkerDispatch(call, id, rev); return e }}))
		}
		w := httptest.NewRecorder()
		return app.Orchestrator.DispatchHTTP(id, rev, w, req), w
	}
	if ok, w := dispatch(d.ID, rec.Revision, "GET", true); !ok || w.Code != 200 || w.Body.String() != "worker response" {
		t.Fatal(ok, w.Code, w.Body.String())
	}
	if ok, w := dispatch(d.ID, rec.Revision, "HEAD", true); !ok || w.Code != 200 || w.Body.Len() != 0 {
		t.Fatal(ok, w.Code, w.Body.String())
	}
	diag := app.Orchestrator.WorkerStatus()
	if !diag.SupervisorConfigured || !diag.ExecutionAvailable || diag.ResourceLimitsEnforced || len(diag.Workers) != 1 || diag.Workers[0].PID <= 0 || diag.Workers[0].State != workerproc.Ready || diag.Dispatch.Completed != 2 || diag.Dispatch.Active != 0 {
		t.Fatal(diag)
	}
	if diag.Workers[0].Plan.Assignments[0].FluxID != d.ID || diag.Workers[0].Plan.Assignments[0].Revision != rec.Revision {
		t.Fatal(diag.Workers[0])
	}
	if ok, _ := dispatch(d.ID, rec.Revision, "GET", false); ok {
		t.Fatal("unadmitted worker dispatch")
	}
	// A route alone is no longer sufficient to enter a worker.
	req := httptest.NewRequest("GET", "/test", nil)
	req = req.WithContext(runtime.WithAdmittedRoute(req.Context(), connectivity.Route{FluxID: d.ID, PathPrefix: "/", Action: "invoke"}))
	if app.Orchestrator.DispatchHTTP(d.ID, rec.Revision, httptest.NewRecorder(), req) {
		t.Fatal("worker accepted without live admission guard")
	}
	if ok, _ := dispatch(d.ID, rec.Revision+1, "GET", true); ok {
		t.Fatal("stale revision")
	}
	now := time.Now()
	if e = app.Store.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := app.Store.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	actor := store.SessionActor{UserID: admin.UserID, TokenHash: []byte("session")}
	if _, e = app.Store.CompleteLogin(ctx, admin, "session", actor.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	group := flux.WorkerGroup{ID: "shared", Name: "Shared", Enabled: true, MaxFluxes: 4}
	if _, e = app.Store.PutWorkerGroup(ctx, actor, group, 0, now); e != nil {
		t.Fatal(e)
	}
	d.Runtime = flux.SharedWorker
	d.WorkerGroup = group.ID
	d.WorkerGroupRevision = 1
	rec, e = app.Orchestrator.Apply(ctx, d, rec.Revision)
	if e != nil {
		t.Fatal(rec, e, supervisor.List())
	}
	second := d
	second.ID = "second"
	second.Name = "Second"
	other, e := app.Orchestrator.Apply(ctx, second, 0)
	if e != nil {
		t.Fatal(other, e, supervisor.List())
	}
	ready := 0
	for _, w := range supervisor.List() {
		if w.State == workerproc.Ready {
			ready++
			if len(w.Plan.Assignments) != 2 {
				t.Fatal(w)
			}
		}
	}
	if ready != 1 {
		t.Fatal(supervisor.List())
	}
	if ok, w := dispatch(second.ID, other.Revision, "GET", true); !ok || w.Body.String() != "worker response" {
		t.Fatal(ok, w.Code, w.Body.String())
	}
	// Revoke a real desired group between IPC launch and response commitment.
	// The guard runs synchronously on the gateway, not in the child.
	group.Enabled = false
	checks := 0
	req = httptest.NewRequest("GET", "/test", nil)
	admitted := runtime.WithAdmittedRoute(req.Context(), connectivity.Route{FluxID: d.ID, PathPrefix: "/", Action: "invoke"})
	req = req.WithContext(runtime.WithWorkerHTTPAdmission(admitted, runtime.WorkerHTTPAdmission{Lease: runtime.HTTPLease{FluxID: d.ID, Revision: rec.Revision}, Route: connectivity.Route{FluxID: d.ID, PathPrefix: "/", Action: "invoke"}, Method: "GET", Path: "/test", Recheck: func(call context.Context) error {
		checks++
		if checks == 2 {
			if _, err := app.Store.PutWorkerGroup(call, actor, group, 1, now); err != nil {
				t.Fatal(err)
			}
		}
		_, err := app.Store.CheckWorkerDispatch(call, d.ID, rec.Revision)
		return err
	}}))
	w := httptest.NewRecorder()
	if app.Orchestrator.DispatchHTTP(d.ID, rec.Revision, w, req) || checks != 2 || w.Flushed || w.Body.Len() != 0 || w.Header().Get("Content-Type") != "" {
		t.Fatal("revoked response committed", checks, w.Result().StatusCode, w.Body.String())
	}
	diag = app.Orchestrator.WorkerStatus()
	if diag.Dispatch.Failed < 1 || diag.Dispatch.Active != 0 {
		t.Fatal(diag.Dispatch)
	}
	if w.Header().Get("Cache-Control") != "" {
		t.Fatal("worker headers leaked")
	}
	if ok, _ := dispatch(d.ID, rec.Revision, "GET", true); ok {
		t.Fatal("stale group admitted")
	}
	d.Runtime = flux.Embedded
	d.WorkerGroup = ""
	d.WorkerGroupRevision = 0
	prev := rec.Revision
	rec, e = app.Orchestrator.Apply(ctx, d, rec.Revision)
	if e != nil {
		t.Fatal(rec, e)
	}
	if ok, _ := dispatch(d.ID, prev, "GET", true); ok {
		t.Fatal("old worker revision admitted")
	}
	if ok, w := dispatch(d.ID, rec.Revision, "GET", true); !ok || w.Body.String() != "worker response" {
		t.Fatal(ok, w.Code, w.Body.String())
	}
}
