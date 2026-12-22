package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/workeripc"
	"github.com/fredsm/conflux-service-hub/internal/workerproc"
	"net/http"
	"sort"
	"sync/atomic"
	"time"
 "github.com/fredsm/conflux-service-hub/internal/reliability"
)

type workerRetry struct {
	plan  workeripc.Plan
	next  time.Time
	delay time.Duration
}
type workerCoordinator struct {
	supervisor                                                                           *workerproc.Supervisor
	retry                                                                                map[string]workerRetry
	attempts, errors                                                                     uint64
	lastAttempt, lastSuccess                                                             time.Time
	dispatchAttempts, dispatchActive, dispatchCompleted, dispatchFailed, dispatchAborted atomic.Uint64
}

func workerID(kind, id string) string {
	h := sha256.Sum256([]byte(kind + ":" + id))
	return kind + "-" + hex.EncodeToString(h[:16])
}
func plannedID(d flux.Definition) string {
	if d.Runtime == flux.SharedWorker {
		return workerID("group", d.WorkerGroup)
	}
	return workerID("flux", d.ID)
}
func (s *workerCoordinator) status(d flux.Definition, rev uint64) runtime.Status {
	out := runtime.Status{ID: d.ID, Revision: rev, State: flux.Stopped}
	if !d.Enabled {
		return out
	}
	out.Revision = 0
	out.State = flux.Failed
	out.Detail = "worker unavailable"
	w, ok := s.supervisor.Status(plannedID(d))
	if !ok {
		return out
	}
	for _, a := range w.Plan.Assignments {
		if a.FluxID == d.ID && a.Revision == rev {
			out.Revision = rev
			switch w.State {
			case workerproc.Ready:
				out.State = flux.Running
				out.Detail = ""
			case workerproc.Starting:
				out.State = flux.Starting
			case workerproc.Stopping:
				out.State = flux.Stopping
			}
			return out
		}
	}
	return out
}
func (s *workerCoordinator) owns(id string) bool {
	for _, w := range s.supervisor.List() {
		if w.State == workerproc.Ready || w.State == workerproc.Starting || w.State == workerproc.Stopping {
			for _, a := range w.Plan.Assignments {
				if a.FluxID == id {
					return true
				}
			}
		}
	}
	return false
}

// AttachWorkers is only called by the trusted Core's explicit supervisor
// opt-in. The default orchestrator and library remain embedded.
func (m *Manager) AttachWorkers(s *workerproc.Supervisor) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || s == nil || m.workers.Load() != nil {
		return ErrActivation
	}
	m.workers.Store(&workerCoordinator{supervisor: s, retry: map[string]workerRetry{}})
	m.store.EnableWorkerExecution()
	return nil
}
func (m *Manager) WorkerExecutionAvailable() bool {
	c := m.workers.Load()
	return c != nil && c.supervisor.Available()
}
func (m *Manager) ReconcileWorkers(ctx context.Context) error {
 if err:=reliability.Lock(ctx,&m.mu);err!=nil{return err}
	defer m.mu.Unlock()
	if m.closed || m.closing.Load() {
		return ErrActivation
	}
	return m.reconcileWorkers(ctx)
}
func (m *Manager) reconcileWorkers(ctx context.Context) (result error) {
	c := m.workers.Load()
	if c == nil {
		return nil
	}
	c.attempts++
	c.lastAttempt = time.Now().UTC()
	defer func() {
		if result != nil {
			c.errors++
		} else {
			c.lastSuccess = time.Now().UTC()
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	records, e := m.store.ListFluxes(ctx)
	if e != nil {
		return e
	}
	plans := map[string]workeripc.Plan{}
	blocked := map[string]bool{}
	for _, rec := range records {
		d := rec.Definition
		if !flux.IsWorkerRuntime(d.Runtime) {
			continue
		}
		id := plannedID(d)
		// Fence migration: no child can execute while an embedded instance still runs.
		if st, e := m.executor.Status(ctx, d.ID); e == nil && st.State != flux.Stopped {
			if e = m.executor.Stop(ctx, d.ID); e != nil {
				blocked[id] = true
				continue
			}
		}
		if !d.Enabled {
			continue
		}
		if _, e := flux.WorkerStaticSettings(d); e != nil {
			blocked[id] = true
			continue
		}
		if d.Runtime == flux.SharedWorker {
			g, e := m.store.WorkerGroup(ctx, d.WorkerGroup)
			// Stale group members are individually unavailable and never included
			// in a current group plan. A later explicit repin can restore membership.
			if e != nil || !g.Definition.Enabled || g.Revision != d.WorkerGroupRevision || g.Definition.MemoryBytes != 0 || g.Definition.CPUQuotaPercent != 0 {
				continue
			}
			p := plans[id]
			if p.WorkerID == "" {
				p = workeripc.Plan{WorkerID: id, Mode: string(d.Runtime), GroupID: d.WorkerGroup, GroupRevision: d.WorkerGroupRevision}
			}
			p.Assignments = append(p.Assignments, workeripc.Assignment{FluxID: d.ID, Revision: rec.Revision})
			if len(p.Assignments) > g.Definition.MaxFluxes {
				blocked[id] = true
			}
			plans[id] = p
		} else {
			plans[id] = workeripc.Plan{WorkerID: id, Mode: string(d.Runtime), Assignments: []workeripc.Assignment{{FluxID: d.ID, Revision: rec.Revision}}}
		}
	}
	for id, p := range plans {
		if blocked[id] || p.Validate() != nil {
			delete(plans, id)
		}
	}
	for id := range c.retry {
		if _, ok := plans[id]; !ok {
			delete(c.retry, id)
		}
	}
	for _, w := range c.supervisor.List() {
		p, ok := plans[w.Plan.WorkerID]
		if w.State == workerproc.Ready || w.State == workerproc.Starting || w.State == workerproc.Stopping {
			if !ok || !p.Matches(w.Plan) {
				_ = c.supervisor.Stop(ctx, w.Plan.WorkerID)
			}
		}
	}
	ids := make([]string, 0, len(plans))
	for id := range plans {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	now := time.Now()
	for _, id := range ids {
		if ctx.Err() != nil {
			break
		}
		p := plans[id]
		w, ok := c.supervisor.Status(id)
		if ok && (w.State == workerproc.Starting || w.State == workerproc.Stopping) {
			continue
		}
		if ok && w.State == workerproc.Ready && p.Matches(w.Plan) {
			if now.Sub(w.StartedAt) > time.Minute {
				delete(c.retry, id)
			}
			continue
		}
		retry := c.retry[id]
		if !p.Matches(retry.plan) {
			retry = workerRetry{plan: p.Clone()}
		}
		if now.Before(retry.next) {
			continue
		}
		if retry.delay == 0 {
			retry.delay = 2 * time.Second
		} else {
			retry.delay = min(2*retry.delay, time.Minute)
		}
		e := c.supervisor.Start(ctx, p)
		retry.next = time.Now().Add(retry.delay)
		c.retry[id] = retry
		m.Events.Record("orchestrator", id, "worker.start", e == nil)
	}
	for _, rec := range records {
		if flux.IsWorkerRuntime(rec.Definition.Runtime) {
			st := c.status(rec.Definition, rec.Revision)
			m.failures[rec.Definition.ID] = rec.Definition.Enabled && st.State != flux.Running
		}
	}
	return ctx.Err()
}

// applyRevision is invoked under the manager lock after durable desired
// revision persistence. Worker placement never enters the embedded factory.
func (m *Manager) applyRevision(ctx context.Context, d flux.Definition, rev uint64) error {
	c := m.workers.Load()
	if c == nil {
		if d.Runtime != flux.Embedded {
			return flux.ErrPlacement
		}
		return m.executor.Apply(ctx, d, rev)
	}
	if d.Runtime == flux.Embedded && !c.owns(d.ID) {
		return m.executor.Apply(ctx, d, rev)
	}
	if e := m.reconcileWorkers(ctx); e != nil {
		return e
	}
	if flux.IsWorkerRuntime(d.Runtime) {
		if !d.Enabled {
			if c.owns(d.ID) {
				return ErrActivation
			}
			if st, e := m.executor.Status(ctx, d.ID); e == nil && st.State != flux.Stopped {
				return ErrActivation
			}
			return nil
		}
		if c.status(d, rev).State == flux.Running {
			return nil
		}
		return ErrActivation
	}
	if c.owns(d.ID) {
		return ErrActivation
	}
	return m.executor.Apply(ctx, d, rev)
}
func (m *Manager) observed(ctx context.Context, rec store.FluxRecord) (runtime.Status, error) {
	if flux.IsWorkerRuntime(rec.Definition.Runtime) {
		if c := m.workers.Load(); c != nil {
			st := c.status(rec.Definition, rec.Revision)
			if st.State == flux.Running {
				if _, e := m.store.CheckWorkerDispatch(ctx, rec.Definition.ID, rec.Revision); e != nil {
					st.State = flux.Degraded
					st.Detail = "worker placement stale"
				}
			}
			return st, nil
		}
		state := flux.Failed
		if !rec.Definition.Enabled {
			state = flux.Stopped
		}
		return runtime.Status{ID: rec.Definition.ID, State: state, Detail: "worker execution disabled"}, nil
	}
	return m.executor.Status(ctx, rec.Definition.ID)
}
func (m *Manager) dispatchWorker(c *workerCoordinator, id string, rev uint64, w http.ResponseWriter, r *http.Request) bool {
	route, ok := runtime.AdmittedRoute(r.Context())
	if !ok || route.FluxID != id || !route.MethodAllowed(r.Method) || r.URL == nil || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		return false
	}
	admission, guarded := runtime.AdmittedWorkerHTTP(r.Context(), runtime.HTTPLease{FluxID: id, Revision: rev}, r.Method, r.URL.Path)
	if !guarded {
		return false
	}
	if values := r.Header.Values("Content-Length"); len(values) > 0 && (len(values) != 1 || values[0] != "0") {
		return false
	}
	check, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	settings, e := m.store.CheckWorkerDispatch(check, id, rev)
	cancel()
	if e != nil {
		return false
	}
	// Body-bearing requests are not transferred to the static-only capability.
	// Reject before any worker IPC; don't drain an unbounded client upload.
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || len(r.Header.Values("Trailer")) != 0 || len(r.Header.Values("Transfer-Encoding")) != 0 || len(r.Header.Values("Upgrade")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 || r.Body != nil && r.Body != http.NoBody {
		w.Header().Set("Connection", "close")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"unexpected_request_body"}}`))
		return true
	}
	ctx, stop := context.WithTimeout(r.Context(), time.Duration(settings.MaxDurationSeconds)*time.Second)
	defer stop()
	rc := http.NewResponseController(w)
	if end, ok := ctx.Deadline(); ok {
		_ = rc.SetWriteDeadline(end.Add(2 * time.Second))
	}
	q := workeripc.DispatchRequest{Version: workeripc.Version, Assignment: workeripc.Assignment{FluxID: id, Revision: rev}, Method: r.Method, Path: r.URL.Path, Prefix: route.PathPrefix, Action: route.Action, Range: len(r.Header.Values("Range")) != 0 || len(r.Header.Values("If-Range")) != 0}
	// The gateway's live route, TLS, credential, policy and placement
	// check runs synchronously before IPC and before each response write.
	c.dispatchAttempts.Add(1)
	c.dispatchActive.Add(1)
	defer c.dispatchActive.Add(^uint64(0))
	committed, e := c.supervisor.Dispatch(ctx, q, w, max(settings.MaxResponseBytes, 4096), admission.Recheck)
	if e == nil {
		c.dispatchCompleted.Add(1)
	} else {
		c.dispatchFailed.Add(1)
		if committed {
			c.dispatchAborted.Add(1)
		}
	}
	if e != nil {
		m.Events.Record("orchestrator", id, "worker.dispatch", false)
	}
	if e != nil && committed {
		panic(http.ErrAbortHandler)
	}
	return e == nil
}
