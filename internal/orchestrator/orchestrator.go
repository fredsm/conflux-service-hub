// Package orchestrator reconciles durable desired state with observed execution.
package orchestrator

import (
	"context"
	"fmt"
	"github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
 "github.com/fredsm/conflux-service-hub/internal/reliability"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

type Manager struct {
	mu       sync.Mutex
	store    *store.Store
	library  *runtime.Library
	executor runtime.ServiceExecutor
	workers  atomic.Pointer[workerCoordinator]
	failures map[string]bool
 embeddedRetries map[string]embeddedRetry
 closing atomic.Bool
	closed   bool
	Events   *diagnostics.Journal
}

type View struct {
	ID                  string         `json:"id"`
	Name                string         `json:"name"`
	Type                string         `json:"type"`
	Enabled             bool           `json:"enabled"`
	Runtime             flux.Runtime   `json:"runtime"`
	WorkerGroup         string         `json:"workerGroup,omitempty"`
	WorkerGroupRevision uint64         `json:"workerGroupRevision,omitempty"`
	DesiredRevision     uint64         `json:"desiredRevision"`
	Observed            runtime.Status `json:"observed"`
	ReconcileFailed     bool           `json:"reconcileFailed"`
}

func New(s *store.Store, l *runtime.Library) *Manager {
	return &Manager{store: s, library: l, executor: runtime.NewEmbedded(l), failures: make(map[string]bool), embeddedRetries:make(map[string]embeddedRetry), Events: diagnostics.New(512)}
}

// Apply persists validated desired state first. If activation fails, the
// desired revision remains durable and the observed revision is reported
// separately. Full draft/activation transactions are a later milestone.
func (m *Manager) Apply(ctx context.Context, d flux.Definition, expected uint64) (store.FluxRecord, error) {
 if err:=reliability.Lock(ctx,&m.mu);err!=nil{return store.FluxRecord{},err}
	defer m.mu.Unlock()
	if m.closed || m.closing.Load() {
		return store.FluxRecord{}, fmt.Errorf("orchestrator closed")
	}
	if err := m.validate(ctx, d); err != nil {
		m.Events.Record("orchestrator", d.ID, "validate", false)
		return store.FluxRecord{}, err
	}
	rec, err := m.store.SaveFlux(ctx, d, expected)
	if err != nil {
		return rec, err
	}
	err = m.applyRevision(ctx, d, rec.Revision)
	m.failures[d.ID] = err != nil
	m.Events.Record("orchestrator", d.ID, "apply", err == nil)
	return rec, err
}

func (m *Manager) Restore(ctx context.Context) error {
 if err:=reliability.Lock(ctx,&m.mu);err!=nil{return err}
	defer m.mu.Unlock()
	if m.closed || m.closing.Load() {
		return fmt.Errorf("orchestrator closed")
	}
	records, err := m.store.ListFluxes(ctx)
	if err != nil {
		return err
	}
	for _, rec := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		if flux.IsWorkerRuntime(rec.Definition.Runtime) {
			if m.workers.Load() == nil {
				m.failures[rec.Definition.ID] = rec.Definition.Enabled
			}
			continue
		}
		status, e := m.executor.Status(ctx, rec.Definition.ID)
		if e == nil && status.Revision == rec.Revision && !m.failures[rec.Definition.ID] {
			continue
		}
		err := m.applyRevision(ctx, rec.Definition, rec.Revision)
		m.failures[rec.Definition.ID] = err != nil
		m.Events.Record("orchestrator", rec.Definition.ID, "restore", err == nil)
	}
	if e := m.reconcileWorkers(ctx); e != nil {
		return e
	}
	return ctx.Err()
}

func (m *Manager) List(ctx context.Context) ([]View, error) {
 if err:=reliability.Lock(ctx,&m.mu);err!=nil{return nil,err}
	defer m.mu.Unlock()
 return m.listLocked(ctx)
}

// TryList avoids waiting behind long control-plane reconciliation.
func(m *Manager) TryList(ctx context.Context)([]View,bool,error){
 if !m.mu.TryLock(){return nil,false,nil}
 defer m.mu.Unlock()
 views,err:=m.listLocked(ctx);return views,true,err
}
func(m *Manager) listLocked(ctx context.Context)([]View,error){
 records, err := m.store.ListFluxes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]View, 0, len(records))
	for _, rec := range records {
		d := rec.Definition
		st, err := m.observed(ctx, rec)
		if err != nil {
			st = runtime.Status{ID: d.ID, State: flux.Stopped}
			if m.failures[d.ID] {
				st.State = flux.Failed
				st.Detail = "activation failed"
			}
		}
		out = append(out, View{ID: d.ID, Name: d.Name, Type: d.Type, Enabled: d.Enabled, Runtime: d.Runtime, WorkerGroup: d.WorkerGroup, WorkerGroupRevision: d.WorkerGroupRevision, DesiredRevision: rec.Revision, Observed: st, ReconcileFailed: m.failures[d.ID] || flux.IsWorkerRuntime(d.Runtime) && d.Enabled && st.State != flux.Running})
	}
	return out, nil
}

func (m *Manager) Close(ctx context.Context) error {
 m.closing.Store(true)
 if err:=reliability.Lock(ctx,&m.mu);err!=nil{return err}
	defer m.mu.Unlock()
	m.closed = true
	err := m.executor.Close(ctx)
	m.Events.Record("orchestrator", "", "close", err == nil)
	return err
}

// DispatchHTTP is called only after the service plane's live admission gate.
func (m *Manager) DispatchHTTP(id string, revision uint64, w http.ResponseWriter, r *http.Request) bool {
 if m.closing.Load(){return false}
	if c := m.workers.Load(); c != nil {
		check, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		rec, e := m.store.Flux(check, id)
		cancel()
		if e != nil || rec.Revision != revision || !rec.Definition.Enabled {
			return false
		}
		if flux.IsWorkerRuntime(rec.Definition.Runtime) {
			return m.dispatchWorker(c, id, revision, w, r)
		}
		if rec.Definition.Runtime != flux.Embedded {
			return false
		}
	}
	return m.executor.DispatchHTTP(id, revision, w, r)
}

// HTTPMetrics samples the observed revision only; no network or secret access.
func (m *Manager) HTTPMetrics(id string) runtime.HTTPMetricsView {
	if c := m.workers.Load(); c != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		rec, e := m.store.Flux(ctx, id)
		defer cancel()
		if e != nil {
			return runtime.HTTPMetricsView{State: "unavailable", SampledAt: time.Now().UTC()}
		}
		if flux.IsWorkerRuntime(rec.Definition.Runtime) {
			st, _ := m.observed(ctx, rec)
			return runtime.HTTPMetricsView{ObservedRevision: st.Revision, State: string(st.State), SampledAt: time.Now().UTC()}
		}
	}
	return m.executor.HTTPMetrics(id)
}

func(m *Manager) TryHTTPSummary()(runtime.HTTPSummary,bool){
 source,ok:=m.executor.(interface{TryHTTPSummary()(runtime.HTTPSummary,bool)})
 if !ok{return runtime.HTTPSummary{},false}
 return source.TryHTTPSummary()
}
