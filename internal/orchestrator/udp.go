package orchestrator

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"net/netip"
)

func (m *Manager) DispatchDatagram(ctx context.Context, lease runtime.NetworkLease, source netip.AddrPort, packet []byte) error {
	e, ok := m.executor.(runtime.DatagramDispatcher)
	if !ok {
		return flux.ErrNetworkUnavailable
	}
	return e.DispatchDatagram(ctx, lease, source, packet)
}
