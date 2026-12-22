package orchestrator

import (
	"context"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

func (m *Manager) topologyCapabilities() []topology.Capability {
	out := []topology.Capability{}
	for _, c := range m.library.Catalog() {
		if !c.Available {
			continue
		}
		out = append(out, topology.Capability{Type: c.ID, Runtime: flux.Embedded})
		if c.ID == flux.DirectHandlerType && m.WorkerExecutionAvailable() {
			out = append(out, topology.Capability{Type: c.ID, Runtime: flux.SharedWorker}, topology.Capability{Type: c.ID, Runtime: flux.DedicatedWorker})
		}
	}
	return out
}
func (m *Manager) TopologyNodes(ctx context.Context) ([]topology.NodeView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.store.TopologyViews(ctx, m.topologyCapabilities(), !m.closed)
}
func (m *Manager) PreviewPlacement(ctx context.Context, r store.PlacementRequest, now time.Time) (store.PlacementPlan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.store.PreviewPlacement(ctx, r, m.topologyCapabilities(), !m.closed, now)
}
