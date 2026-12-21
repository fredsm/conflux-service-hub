package dataplane

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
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
	return m.startNetworkStream(ctx, p, p.Forward.Settings.MaxSessions, counter, func(life context.Context, conn net.Conn) { m.serveForward(life, p, dispatcher, conn, counter) })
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
	handshakeRelease, ok := m.netGuard.ReserveHandshake()
	if !ok {
		c.abuseRejected.Add(1)
		return
	}
	handshake, end := context.WithTimeout(ctx, time.Duration(settings.ConnectTimeoutSeconds)*time.Second)
	e := conn.HandshakeContext(handshake)
	handshakeRelease()
	end()
	if e != nil {
		c.tlsGuardRejected.Add(1)
		return
	}
	state := conn.ConnectionState()
	lease := runtime.NetworkLease{FluxID: p.Forward.FluxID, Revision: p.Forward.Revision, ListenerID: p.ID, ListenerGeneration: p.Generation}
	a := runtime.ForwardAdmission{Lease: lease,
		Dial: func(ctx context.Context, target runtime.ForwardTarget, method string) (net.Conn, error) {
			release, ok := m.netBudget.ReserveSetup()
			if !ok {
				return nil, flux.ErrNetworkUnavailable
			}
			defer release()
			check, end := context.WithTimeout(ctx, 3*time.Second)
			dialer, e := m.vault.ForwardAccess(check, p.ID, p.Generation, lease.FluxID, lease.Revision, remote.AddrPort().Addr(), state, target.Host, target.Port, method, netip.AddrPort{}, time.Now())
			end()
			if e != nil {
				c.policyDenied.Add(1)
				return nil, e
			}
			c.admitted.Add(1)
			conn, e := dialer.Dial(ctx)
			if e != nil {
				c.destinationDialFailed.Add(1)
			}
			return conn, e
		},
		Check: func(ctx context.Context, target runtime.ForwardTarget, method string, peer netip.AddrPort) error {
			check, end := context.WithTimeout(ctx, 3*time.Second)
			defer end()
			_, e := m.vault.ForwardAccess(check, p.ID, p.Generation, lease.FluxID, lease.Revision, remote.AddrPort().Addr(), state, target.Host, target.Port, method, peer, time.Now())
			if e != nil {
				c.policyRecheckDenied.Add(1)
			}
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
