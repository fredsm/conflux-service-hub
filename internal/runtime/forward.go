package runtime

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"net"
)

// RegisterForwardProxy is typed trusted Core startup, not generic registration.
func (l *Library) RegisterForwardProxy(prepare func(context.Context, flux.Definition) error, factory func(flux.Definition) (Instance, error)) error {
	if prepare == nil || factory == nil {
		return flux.ErrNetworkSettings
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.forwardFactory != nil {
		return flux.ErrNetworkUnavailable
	}
	l.forwardPrepare, l.forwardFactory = prepare, factory
	c := l.catalog[flux.HTTPForwardProxyType]
	c.Available = true
	l.catalog[c.ID] = c
	return nil
}
func (e *EmbeddedExecutor) DispatchForward(ctx context.Context, lease NetworkLease, conn net.Conn) error {
	if _, ok := AdmittedForward(ctx, lease); !ok || conn == nil {
		return flux.ErrNetworkUnavailable
	}
	e.mu.Lock()
	s := e.slots[lease.FluxID]
	if s == nil || s.status.State != flux.Running || s.status.Revision != lease.Revision {
		e.mu.Unlock()
		return flux.ErrNetworkUnavailable
	}
	stream, ok := s.instance.(ForwardDispatcher)
	e.mu.Unlock()
	if !ok {
		return flux.ErrNetworkUnavailable
	}
	// Never hold the executor lock across a proxy session.
	return stream.DispatchForward(ctx, lease, conn)
}
