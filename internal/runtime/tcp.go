package runtime

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"net"
)

type stoppedNetwork struct{}

func (stoppedNetwork) Start(context.Context) error { return flux.ErrNetworkUnavailable }
func (stoppedNetwork) Stop(context.Context) error  { return nil }

// RegisterTCPProxy is typed trusted Core startup, not generic registration.
func (l *Library) RegisterTCPProxy(prepare func(context.Context, flux.Definition) error, factory func(flux.Definition) (Instance, error)) error {
	if prepare == nil || factory == nil {
		return flux.ErrNetworkSettings
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.tcpFactory != nil {
		return flux.ErrNetworkUnavailable
	}
	l.tcpPrepare, l.tcpFactory = prepare, factory
	c := l.catalog[flux.TCPProxyType]
	c.Available = true
	l.catalog[c.ID] = c
	return nil
}
func (e *EmbeddedExecutor) DispatchStream(ctx context.Context, lease NetworkLease, conn net.Conn) error {
	if _, ok := AdmittedStream(ctx, lease); !ok || conn == nil {
		return flux.ErrNetworkUnavailable
	}
	e.mu.Lock()
	s := e.slots[lease.FluxID]
	if s == nil || s.status.State != flux.Running || s.status.Revision != lease.Revision {
		e.mu.Unlock()
		return flux.ErrNetworkUnavailable
	}
	stream, ok := s.instance.(StreamDispatcher)
	e.mu.Unlock()
	if !ok {
		return flux.ErrNetworkUnavailable
	}
	// TCP instances cancel and account for their streams independently of the
	// HTTP request lease. Never hold the executor lock across a tunnel.
	return stream.DispatchStream(ctx, lease, conn)
}
