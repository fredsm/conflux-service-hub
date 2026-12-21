package dataplane

import (
	"context"
	"crypto/tls"
	"net"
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
	return m.startNetworkStream(ctx, p, p.TCP.Settings.MaxSessions, counter, func(life context.Context, conn net.Conn) { m.serveTCP(life, p, dispatcher, conn, counter) })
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
		handshakeRelease, ok := m.netGuard.ReserveHandshake()
		if !ok {
			counter.abuseRejected.Add(1)
			return
		}
		handshake, end := context.WithTimeout(ctx, time.Duration(settings.ConnectTimeoutSeconds)*time.Second)
		err := t.HandshakeContext(handshake)
		handshakeRelease()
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
			release, ok := m.netBudget.ReserveSetup()
			if !ok {
				return nil, flux.ErrNetworkUnavailable
			}
			defer release()
			check, end := context.WithTimeout(ctx, 3*time.Second)
			dialer, e := m.vault.TCPAccess(check, p.ID, p.Generation, lease.FluxID, lease.Revision, remote.AddrPort().Addr(), state, true, time.Now())
			end()
			if e != nil {
				counter.policyDenied.Add(1)
				return nil, e
			}
			counter.admitted.Add(1)
			conn, e := dialer.Dial(ctx)
			if e != nil {
				counter.destinationDialFailed.Add(1)
			}
			return conn, e
		},
		Report: func(toDestination, toClient int64) {
			counter.tcpOut.Add(uint64(toDestination))
			counter.tcpIn.Add(uint64(toClient))
		},
		Check: func(ctx context.Context) error {
			check, end := context.WithTimeout(ctx, 3*time.Second)
			defer end()
			_, e := m.vault.TCPAccess(check, p.ID, p.Generation, lease.FluxID, lease.Revision, remote.AddrPort().Addr(), state, false, time.Now())
			if e != nil {
				counter.policyRecheckDenied.Add(1)
			}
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
