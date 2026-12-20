package orchestrator

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"net"
)

func (m *Manager) DispatchForward(ctx context.Context, lease runtime.NetworkLease, conn net.Conn) error {
	e, ok := m.executor.(runtime.ForwardDispatcher)
	if !ok {
		return flux.ErrNetworkUnavailable
	}
	return e.DispatchForward(ctx, lease, conn)
}
