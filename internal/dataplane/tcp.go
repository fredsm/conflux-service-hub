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

func (m *Manager) startTCP(ctx context.Context, p store.ListenerPlan, counter *listenerCounters) error {
	dispatcher, ok := m.dispatch.(runtime.StreamDispatcher)
	if !ok || p.TCP == nil || p.Code != "ready" || m.Reserved(p.Listener) {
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
	listener := newBoundedListener(raw, p.TCP.Settings.MaxSessions, counter)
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
				m.serveTCP(life, p, dispatcher, raw, counter)
			}(c)
		}
	}()
	return nil
}
func (m *Manager) serveTCP(life context.Context, p store.ListenerPlan, dispatcher runtime.StreamDispatcher, raw net.Conn, counter *listenerCounters) {
	remote, ok := raw.RemoteAddr().(*net.TCPAddr)
	if !ok || !store.TCPSourceAllowed(p.Listener, remote.AddrPort().Addr()) {
		counter.authDenied.Add(1)
		return
	}
	settings := p.TCP.Settings
	ctx, cancel := context.WithTimeout(life, time.Duration(settings.MaxDurationSeconds)*time.Second)
	defer cancel()
	closeOnCancel := context.AfterFunc(ctx, func() { raw.Close() })
	defer closeOnCancel()
	var conn net.Conn = raw
	var state *tls.ConnectionState
	if p.Listener.CertificateProfileID != "" {
		if p.TLS == nil {
			counter.tlsGuardRejected.Add(1)
			return
		}
		t := tls.Server(raw, p.TLS.Clone())
		handshake, end := context.WithTimeout(ctx, time.Duration(settings.ConnectTimeoutSeconds)*time.Second)
		err := t.HandshakeContext(handshake)
		end()
		if err != nil {
			counter.tlsGuardRejected.Add(1)
			return
		}
		s := t.ConnectionState()
		state = &s
		conn = t
	}
	lease := runtime.NetworkLease{FluxID: p.TCP.FluxID, Revision: p.TCP.Revision, ListenerID: p.ID, ListenerGeneration: p.Generation}
	admission := runtime.StreamAdmission{
		Lease: lease,
		Dial: func(ctx context.Context) (net.Conn, error) {
			check, end := context.WithTimeout(ctx, 3*time.Second)
			dialer, e := m.vault.TCPAccess(check, p.ID, p.Generation, lease.FluxID, lease.Revision, remote.AddrPort().Addr(), state, true, time.Now())
			end()
			if e != nil {
				counter.policyDenied.Add(1)
				return nil, e
			}
			counter.admitted.Add(1)
			return dialer.Dial(ctx)
		},
		Report: func(toDestination, toClient int64) {
			counter.tcpOut.Add(uint64(toDestination))
			counter.tcpIn.Add(uint64(toClient))
		},
		Check: func(ctx context.Context) error {
			check, end := context.WithTimeout(ctx, 3*time.Second)
			defer end()
			_, e := m.vault.TCPAccess(check, p.ID, p.Generation, lease.FluxID, lease.Revision, remote.AddrPort().Addr(), state, false, time.Now())
			return e
		},
	}
	if ctx.Err() != nil {
		return
	}
	if err := dispatcher.DispatchStream(runtime.WithStreamAdmission(ctx, admission), lease, conn); err != nil {
		counter.unavailable.Add(1)
	} else {
		counter.dispatched.Add(1)
	}
}
