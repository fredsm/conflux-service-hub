package dataplane

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (m *Manager) startForward(ctx context.Context, p store.ListenerPlan, counter *listenerCounters) error {
	dispatcher, ok := m.dispatch.(runtime.ForwardDispatcher)
	if !ok || p.Forward == nil || p.TLS == nil || p.Code != "ready" || m.Reserved(p.Listener) {
		return flux.ErrNetworkUnavailable
	}
	address, err := netip.ParseAddrPort(p.Listener.Address)
	if err != nil {
		return err
	}
	network := "tcp4"
	if address.Addr().Is6() {
		network = "tcp6"
	}
	raw, err := (&net.ListenConfig{}).Listen(ctx, network, p.Listener.Address)
	if err != nil {
		return err
	}
	listener := newBoundedListener(raw, p.Forward.Settings.MaxSessions, counter)
	life, cancel := context.WithCancel(context.Background())
	stop := func() { cancel(); listener.Close() }
	live := &liveListener{plan: p, done: make(chan struct{}), owner: "embedded", tcpStop: stop, started: time.Now().UTC()}
	m.live[p.ID] = live
	go func() {
		var wg sync.WaitGroup
		defer func() { stop(); wg.Wait(); close(live.done); m.Notify() }()
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			select {
			case m.tcpSlots <- struct{}{}:
			case <-life.Done():
				c.Close()
				return
			default:
				counter.unavailable.Add(1)
				c.Close()
				continue
			}
			wg.Add(1)
			go func(raw net.Conn) {
				defer wg.Done()
				defer func() { <-m.tcpSlots }()
				defer raw.Close()
				m.serveForward(life, p, dispatcher, raw, counter)
			}(c)
		}
	}()
	return nil
}
func (m *Manager) serveForward(life context.Context, p store.ListenerPlan, dispatcher runtime.ForwardDispatcher, raw net.Conn, c *listenerCounters) {
	remote, ok := raw.RemoteAddr().(*net.TCPAddr)
	if !ok || !store.TCPSourceAllowed(p.Listener, remote.AddrPort().Addr()) {
		c.authDenied.Add(1)
		return
	}
	settings := p.Forward.Settings
	ctx, cancel := context.WithTimeout(life, time.Duration(settings.MaxDurationSeconds)*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	conn := tls.Server(raw, p.TLS.Clone())
	handshake, end := context.WithTimeout(ctx, time.Duration(settings.ConnectTimeoutSeconds)*time.Second)
	e := conn.HandshakeContext(handshake)
	end()
	if e != nil {
		c.tlsGuardRejected.Add(1)
		return
	}
	state := conn.ConnectionState()
	lease := runtime.NetworkLease{FluxID: p.Forward.FluxID, Revision: p.Forward.Revision, ListenerID: p.ID, ListenerGeneration: p.Generation}
	a := runtime.ForwardAdmission{Lease: lease,
		Dial: func(ctx context.Context, target runtime.ForwardTarget, method string) (net.Conn, error) {
			check, end := context.WithTimeout(ctx, 3*time.Second)
			dialer, e := m.vault.ForwardAccess(check, p.ID, p.Generation, lease.FluxID, lease.Revision, remote.AddrPort().Addr(), state, target.Host, target.Port, method, netip.AddrPort{}, time.Now())
			end()
			if e != nil {
				c.policyDenied.Add(1)
				return nil, e
			}
			c.admitted.Add(1)
			return dialer.Dial(ctx)
		},
		Check: func(ctx context.Context, target runtime.ForwardTarget, method string, peer netip.AddrPort) error {
			check, end := context.WithTimeout(ctx, 3*time.Second)
			defer end()
			_, e := m.vault.ForwardAccess(check, p.ID, p.Generation, lease.FluxID, lease.Revision, remote.AddrPort().Addr(), state, target.Host, target.Port, method, peer, time.Now())
			return e
		},
		Report: func(out, in int64) { c.forwardOut.Add(uint64(out)); c.forwardIn.Add(uint64(in)) },
	}
	c.requests.Add(1)
	if e = dispatcher.DispatchForward(runtime.WithForwardAdmission(ctx, a), lease, conn); e != nil {
		c.unavailable.Add(1)
	} else {
		c.dispatched.Add(1)
	}
}
