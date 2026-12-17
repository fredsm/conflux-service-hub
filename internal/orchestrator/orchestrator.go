// Package orchestrator reconciles durable desired state with observed execution.
package orchestrator

import (
	"context"
	"fmt"
	"github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"net/http"
	"sync"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

type Manager struct {
	mu       sync.Mutex
	store    *store.Store
	library  *runtime.Library
	executor *runtime.EmbeddedExecutor
	failures map[string]bool
	closed   bool
	Events   *diagnostics.Journal
}

type View struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Type            string         `json:"type"`
	Enabled         bool           `json:"enabled"`
	Runtime         flux.Runtime   `json:"runtime"`
	DesiredRevision uint64         `json:"desiredRevision"`
	Observed        runtime.Status `json:"observed"`
	ReconcileFailed bool           `json:"reconcileFailed"`
}

func New(s *store.Store, l *runtime.Library) *Manager {
	return &Manager{store: s, library: l, executor: runtime.NewEmbedded(l), failures: make(map[string]bool), Events: diagnostics.New(512)}
}

// Apply persists validated desired state first. If activation fails, the
// desired revision remains durable and the observed revision is reported
// separately. Full draft/activation transactions are a later milestone.
func (m *Manager) Apply(ctx context.Context, d flux.Definition, expected uint64) (store.FluxRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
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
	err = m.executor.Apply(ctx, d, rec.Revision)
	m.failures[d.ID] = err != nil
	m.Events.Record("orchestrator", d.ID, "apply", err == nil)
	return rec, err
}

func (m *Manager) Restore(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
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
		status, e := m.executor.Status(ctx, rec.Definition.ID)
		if e == nil && status.Revision == rec.Revision && !m.failures[rec.Definition.ID] {
			continue
		}
		err := m.executor.Apply(ctx, rec.Definition, rec.Revision)
		m.failures[rec.Definition.ID] = err != nil
		m.Events.Record("orchestrator", rec.Definition.ID, "restore", err == nil)
	}
	return ctx.Err()
}

func (m *Manager) List(ctx context.Context) ([]View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	records, err := m.store.ListFluxes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]View, 0, len(records))
	for _, rec := range records {
		d := rec.Definition
		st, err := m.executor.Status(ctx, d.ID)
		if err != nil {
			st = runtime.Status{ID: d.ID, State: flux.Stopped}
			if m.failures[d.ID] {
				st.State = flux.Failed
				st.Detail = "activation failed"
			}
		}
		out = append(out, View{ID: d.ID, Name: d.Name, Type: d.Type, Enabled: d.Enabled, Runtime: d.Runtime, DesiredRevision: rec.Revision, Observed: st, ReconcileFailed: m.failures[d.ID]})
	}
	return out, nil
}

func (m *Manager) Close(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	err := m.executor.Close(ctx)
	m.Events.Record("orchestrator", "", "close", err == nil)
	return err
}

// DispatchHTTP is called only after the service plane's live admission gate.
func (m *Manager) DispatchHTTP(id string, revision uint64, w http.ResponseWriter, r *http.Request) bool {
	return m.executor.DispatchHTTP(id, revision, w, r)
}

// HTTPMetrics samples the observed revision only; no network or secret access.
func (m *Manager) HTTPMetrics(id string) runtime.HTTPMetricsView { return m.executor.HTTPMetrics(id) }
