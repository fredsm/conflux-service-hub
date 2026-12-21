package orchestrator

import (
	"context"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

type ReconcileActivation struct {
	store.ReconcileResult
	Failed []string `json:"failed,omitempty"`
}

func (m *Manager) ReconcileBlueprint(ctx context.Context, a store.SessionActor, r store.ReconcileRequest, token string, now time.Time) (ReconcileActivation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out ReconcileActivation
	if m.closed {
		return out, ErrActivation
	}
	replay, e := m.store.ReconciliationReceipt(ctx, a, r, token, now)
	if e == nil {
		out.ReconcileResult = replay
		return out, nil
	}
	if !errors.Is(e, store.ErrNotFound) {
		return out, e
	}
	p, e := m.store.PreviewReconciliation(ctx, a, r, now)
	if e != nil {
		return out, e
	}
	if p.Blocked || p.Token != token {
		return out, store.ErrConflict
	}
	for _, c := range p.Changes {
		if c.Action == "unchanged" || c.Action == "retain_retired" {
			continue
		}
		if e = m.ValidateManaged(ctx, c.Definition); e != nil {
			return out, e
		}
	}
	// Recheck all transactional conditions after runtime validation.
	out.ReconcileResult, e = m.store.CommitReconciliation(ctx, a, r, token, now)
	if e != nil {
		return out, e
	}
	for _, rec := range out.Records {
		d := rec.Definition
		actual, e := m.store.Flux(ctx, d.ID)
		if e == nil && actual.Revision == rec.Revision {
			e = m.applyRevision(ctx, d, rec.Revision)
		} else if e == nil {
			e = store.ErrConflict
		}
		m.failures[d.ID] = e != nil
		m.Events.Record("orchestrator", d.ID, "blueprint.reconcile", e == nil)
		if e != nil {
			out.Failed = append(out.Failed, d.ID)
		}
	}
	if len(out.Failed) > 0 {
		return out, ErrActivation
	}
	return out, nil
}

type ReconcileObservation struct {
	FluxID   string          `json:"flux_id"`
	Observed *runtime.Status `json:"observed,omitempty"`
	Runtime  string          `json:"runtime"`
}
type ReconciliationView struct {
	store.ReconcileStatus
	Observations []ReconcileObservation `json:"observations"`
}

func (m *Manager) reconciliationObservation(ctx context.Context, rec store.FluxRecord) ReconcileObservation {
	o := ReconcileObservation{FluxID: rec.Definition.ID, Runtime: "unknown"}
	st, e := m.observed(ctx, rec)
	if e == nil {
		o.Observed = &st
		switch {
		case !rec.Definition.Enabled && st.State == flux.Stopped:
			o.Runtime = "in_sync"
		case rec.Definition.Enabled && st.State == flux.Running && st.Revision == rec.Revision:
			o.Runtime = "in_sync"
		default:
			o.Runtime = "out_of_sync"
		}
	}
	if m.failures[rec.Definition.ID] {
		o.Runtime = "activation_failed"
	}
	return o
}
func (m *Manager) BlueprintReconciliationStatus(ctx context.Context, id string, now time.Time) (ReconciliationView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out ReconciliationView
	if m.closed {
		return out, ErrActivation
	}
	s, e := m.store.ReconciliationStatus(ctx, id, now)
	if e != nil {
		return out, e
	}
	out.ReconcileStatus = s
	out.Observations = []ReconcileObservation{}
	for _, v := range s.Members {
		out.Observations = append(out.Observations, m.reconciliationObservation(ctx, v.Record))
	}
	return out, nil
}
func (m *Manager) RecoverBlueprintFlux(ctx context.Context, a store.SessionActor, id, fid string, deploymentRevision, fluxRevision uint64, now time.Time) (ReconcileObservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ReconcileObservation{}, ErrActivation
	}
	rec, e := m.store.AuthorizeReconciliationRecovery(ctx, a, id, fid, deploymentRevision, fluxRevision, now)
	if e != nil {
		return ReconcileObservation{}, e
	}
	o := m.reconciliationObservation(ctx, rec)
	if o.Runtime == "in_sync" {
		return o, nil
	}
	if e = m.ValidateManaged(ctx, rec.Definition); e != nil {
		return o, e
	}
	// Validate current state again after validation, including a possible
	// concurrent safety stop. Recovery is never a desired-state mutation.
	actual, e := m.store.Flux(ctx, fid)
	if e != nil {
		return o, e
	}
	if actual.Revision != rec.Revision {
		return o, store.ErrConflict
	}
	e = m.applyRevision(ctx, rec.Definition, rec.Revision)
	m.failures[fid] = e != nil
	m.Events.Record("orchestrator", fid, "blueprint.recover", e == nil)
	o = m.reconciliationObservation(ctx, rec)
	if e != nil {
		return o, ErrActivation
	}
	return o, nil
}
