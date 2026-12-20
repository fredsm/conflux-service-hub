package orchestrator

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"net"
)

func (m *Manager) StreamReady(ctx context.Context, id string, rev uint64) bool {
	st, e := m.executor.Status(ctx, id)
	return e == nil && st.State == flux.Running && st.Revision == rev
}
func (m *Manager) DispatchStream(ctx context.Context, lease runtime.NetworkLease, conn net.Conn) error {
	e, ok := m.executor.(runtime.StreamDispatcher)
	if !ok {
		return flux.ErrNetworkUnavailable
	}
	return e.DispatchStream(ctx, lease, conn)
}
