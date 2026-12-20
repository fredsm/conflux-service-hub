package runtime

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"net/netip"
)

// RegisterUDPProxy is typed trusted Core startup, not generic registration.
func (l *Library) RegisterUDPProxy(prepare func(context.Context, flux.Definition) error, factory func(flux.Definition) (Instance, error)) error {
	if prepare == nil || factory == nil {
		return flux.ErrNetworkSettings
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.udpFactory != nil {
		return flux.ErrNetworkUnavailable
	}
	l.udpPrepare, l.udpFactory = prepare, factory
	c := l.catalog[flux.UDPProxyType]
	c.Available = true
	l.catalog[c.ID] = c
	return nil
}
func (e *EmbeddedExecutor) DispatchDatagram(ctx context.Context, lease NetworkLease, source netip.AddrPort, packet []byte) error {
	if _, ok := AdmittedDatagram(ctx, lease, source); !ok || !source.IsValid() {
		return flux.ErrNetworkUnavailable
	}
	e.mu.Lock()
	s := e.slots[lease.FluxID]
	if s == nil || s.status.State != flux.Running || s.status.Revision != lease.Revision {
		e.mu.Unlock()
		return flux.ErrNetworkUnavailable
	}
	relay, ok := s.instance.(DatagramDispatcher)
	e.mu.Unlock()
	if !ok {
		return flux.ErrNetworkUnavailable
	}
	// Do not hold the executor lock during dispatch.
	return relay.DispatchDatagram(ctx, lease, source, packet)
}
