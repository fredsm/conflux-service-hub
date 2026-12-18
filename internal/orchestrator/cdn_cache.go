package orchestrator

import (
	"context"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (m *Manager) PurgeCDNCache(ctx context.Context, a store.SessionActor, id string, expected uint64, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrActivation
	}
	if err := m.store.AuthorizeCDNPurge(ctx, a, id, expected, now); err != nil {
		return err
	}
	ok := m.executor.PurgeCDNCache(id, expected)
	m.Events.Record("orchestrator", id, "cache.purge", ok)
	if !ok {
		return ErrActivation
	}
	return nil
}
