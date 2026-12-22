package orchestrator

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"time"
)

type embeddedRetry struct {
	revision uint64
	next     time.Time
	delay    time.Duration
}

// ReconcileEmbedded retries only known failed enabled embedded activations.
// No automatic replacement of a previously running or uncertain instance,
// no new revision, no fallback from worker placement. One attempt per tick.
// Skip a busy control plane instead of building a queue.
func (m *Manager) ReconcileEmbedded(ctx context.Context, now time.Time) error {
	if !m.mu.TryLock() {
		return nil
	}
	defer m.mu.Unlock()
	if m.closed || m.closing.Load() {
		return ErrActivation
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	pending := false
	for _, failed := range m.failures {
		if failed {
			pending = true
			break
		}
	}
	if !pending {
		clear(m.embeddedRetries)
		return nil
	}
	records, err := m.store.ListFluxes(ctx)
	if err != nil {
		return err
	}
	desired := make(map[string]uint64)
	for _, r := range records {
		if r.Definition.Enabled && r.Definition.Runtime == flux.Embedded && m.failures[r.Definition.ID] {
			desired[r.Definition.ID] = r.Revision
		}
	}
	for id, retry := range m.embeddedRetries {
		if desired[id] != retry.revision {
			delete(m.embeddedRetries, id)
		}
	}
	for _, rec := range records {
		d := rec.Definition
		if desired[d.ID] != rec.Revision {
			continue
		}
		if worker := m.workers.Load(); worker != nil && worker.owns(d.ID) {
			continue
		}
		retry := m.embeddedRetries[d.ID]
		if now.Before(retry.next) {
			continue
		}
		st, e := m.executor.Status(ctx, d.ID)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if e == nil && (st.State != flux.Stopped || st.Revision >= rec.Revision) {
			continue
		}
		// Re-evaluate exact desired record under the orchestrator lock; all
		// normal preparation and live dependency checks remain in Apply.
		err = m.executor.Apply(ctx, d, rec.Revision)
		if err == nil {
			delete(m.embeddedRetries, d.ID)
			m.failures[d.ID] = false
		} else {
			delay := retry.delay * 2
			if delay == 0 {
				delay = 5 * time.Second
			}
			delay = min(delay, time.Minute)
			m.embeddedRetries[d.ID] = embeddedRetry{rec.Revision, now.Add(delay), delay}
		}
		m.Events.Record("orchestrator", d.ID, "embedded.retry", err == nil)
		return err
	}
	return nil
}
