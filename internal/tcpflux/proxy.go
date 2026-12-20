package tcpflux

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/netstream"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"net"
	"sync"
	"time"
)

type Proxy struct {
	id       string
	settings flux.NetworkSettings
	mu       sync.Mutex
	life     context.Context
	cancel   context.CancelFunc
	active   int
	idle     chan struct{}
}

func New(d flux.Definition) (*Proxy, error) {
	s, e := flux.NetworkSettingsFor(d)
	if e != nil || d.Type != flux.TCPProxyType {
		return nil, flux.ErrNetworkSettings
	}
	return &Proxy{id: d.ID, settings: s}, nil
}
func (p *Proxy) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if p.life != nil && p.life.Err() == nil {
		return nil
	}
	if p.active != 0 {
		return flux.ErrNetworkUnavailable
	}
	p.life, p.cancel = context.WithCancel(context.Background())
	return nil
}
func (p *Proxy) Stop(ctx context.Context) error {
	p.mu.Lock()
	if p.cancel != nil {
		p.cancel()
	}
	idle, n := p.idle, p.active
	p.mu.Unlock()
	if n == 0 {
		return nil
	}
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (p *Proxy) DispatchStream(ctx context.Context, lease runtime.NetworkLease, conn net.Conn) error {
	a, ok := runtime.AdmittedStream(ctx, lease)
	if !ok || lease.FluxID != p.id || lease.ListenerID != p.settings.ListenerID {
		return flux.ErrNetworkUnavailable
	}
	p.mu.Lock()
	if p.life == nil || p.life.Err() != nil || p.active >= p.settings.MaxSessions {
		p.mu.Unlock()
		return flux.ErrNetworkUnavailable
	}
	if p.active == 0 {
		p.idle = make(chan struct{})
	}
	p.active++
	life := p.life
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.active--
		if p.active == 0 {
			close(p.idle)
		}
		p.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(p.settings.MaxDurationSeconds)*time.Second)
	defer cancel()
	stop := context.AfterFunc(life, cancel)
	defer stop()
	if life.Err() != nil {
		return flux.ErrNetworkUnavailable
	}
	upstream, err := a.Dial(ctx)
	if err != nil {
		return err
	}
	defer upstream.Close()
	if err = a.Check(ctx); err != nil {
		return err
	}
	// Live revocation checks run independently from blocked socket reads/writes.
	rechecked := make(chan struct{})
	go func() {
		defer close(rechecked)
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				check, end := context.WithTimeout(ctx, 3*time.Second)
				err := a.Check(check)
				end()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()
	counts, err := netstream.Relay(ctx, conn, upstream, time.Duration(p.settings.IdleSeconds)*time.Second, p.settings.MaxBytesPerSession)
	cancel()
	<-rechecked
	if a.Report != nil {
		a.Report(counts.ToDestination, counts.ToClient)
	}
	return err
}
