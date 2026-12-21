package dataplane

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/netbudget"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"net"
	"net/netip"
	"sync"
	"time"
)

func (m *Manager) startUDP(ctx context.Context, p store.ListenerPlan, c *listenerCounters) error {
	dispatcher, ok := m.dispatch.(runtime.DatagramDispatcher)
	if !ok || p.UDP == nil || p.Code != "ready" || m.Reserved(p.Listener) {
		return flux.ErrNetworkUnavailable
	}
	addr, err := netip.ParseAddrPort(p.Listener.Address)
	if err != nil {
		return err
	}
	network := "udp4"
	if addr.Addr().Is6() {
		network = "udp6"
	}
	pc, err := (&net.ListenConfig{}).ListenPacket(ctx, network, p.Listener.Address)
	if err != nil {
		return err
	}
	raw := pc.(*net.UDPConn)
	life, cancel := context.WithCancel(context.Background())
	var sessionMu sync.Mutex
	accepting := true
	stop := func() { sessionMu.Lock(); accepting = false; sessionMu.Unlock(); cancel(); raw.Close() }
	live := &liveListener{plan: p, done: make(chan struct{}), owner: "embedded", stopNetwork: stop, started: time.Now().UTC()}
	m.live[p.ID] = live
	lease := runtime.NetworkLease{FluxID: p.UDP.FluxID, Revision: p.UDP.Revision, ListenerID: p.ID, ListenerGeneration: p.Generation}
	settings := p.UDP.Settings
	var sessions sync.WaitGroup
	go func() {
		defer func() { stop(); sessions.Wait(); close(live.done); m.Notify() }()
		buf := make([]byte, 65536)
		// Aggregate ingress limit, independent of the number of apparent clients.
		window := time.Now()
		count := 0
		limit := min(10000, settings.MaxSessions*settings.MaxPacketsPerSecond)
		for {
			n, remote, e := raw.ReadFromUDPAddrPort(buf)
			if e != nil {
				if life.Err() != nil {
					return
				}
				if n > 0 {
					c.udpDrops.Add(1)
					continue
				}
				return
			}
			if life.Err() != nil {
				return
			}
			now := time.Now()
			if now.Sub(window) >= time.Second {
				window = now
				count = 0
			}
			count++
			if n == 0 || n > settings.MaxDatagramBytes || count > limit {
				c.udpDrops.Add(1)
				continue
			}
			if remote.Port() == 0 || !store.TCPSourceAllowed(p.Listener, remote.Addr()) {
				c.authDenied.Add(1)
				c.udpDrops.Add(1)
				continue
			}
			if !m.netGuard.PermitPacket(remote.Addr(), now) {
				c.abuseRejected.Add(1)
				c.udpDrops.Add(1)
				continue
			}
			source := remote
			a := runtime.DatagramAdmission{Lease: lease, Source: source,
				Dial: func(ctx context.Context) (net.Conn, error) {
					release, ok := m.netBudget.ReserveSetup()
					if !ok {
						return nil, flux.ErrNetworkUnavailable
					}
					defer release()
					check, end := context.WithTimeout(ctx, 3*time.Second)
					dialer, e := m.vault.UDPAccess(check, p.ID, p.Generation, lease.FluxID, lease.Revision, source.Addr(), true, time.Now())
					end()
					if e != nil {
						c.policyDenied.Add(1)
						return nil, e
					}
					conn, e := dialer.Dial(ctx)
					if e != nil {
						c.destinationDialFailed.Add(1)
					}
					return conn, e
				},
				Check: func(ctx context.Context) error {
					check, end := context.WithTimeout(ctx, 3*time.Second)
					defer end()
					_, e := m.vault.UDPAccess(check, p.ID, p.Generation, lease.FluxID, lease.Revision, source.Addr(), false, time.Now())
					if e != nil {
						c.policyRecheckDenied.Add(1)
					}
					return e
				},
				Reply: func(b []byte) error {
					if life.Err() != nil {
						return life.Err()
					}
					// All replies share this socket; a short write deadline bounds retirement.
					// Concurrent SetWriteDeadline calls use the same bounded horizon.
					if e := raw.SetWriteDeadline(time.Now().Add(time.Second)); e != nil {
						return e
					}
					n, e := raw.WriteToUDPAddrPort(b, source)
					if e == nil && n != len(b) {
						return flux.ErrNetworkUnavailable
					}
					return e
				},
				Reserve: func() (func(), bool) {
					sessionMu.Lock()
					defer sessionMu.Unlock()
					if !accepting || life.Err() != nil {
						return nil, false
					}
					sourceRelease, ok := m.netGuard.ReserveDatagram(source.Addr(), time.Now())
					if !ok {
						c.abuseRejected.Add(1)
						return nil, false
					}
					release, ok := m.netBudget.Reserve(netbudget.Datagram, netbudget.DatagramBufferBytes(settings.MaxDatagramBytes))
					if !ok {
						sourceRelease()
						return nil, false
					}
					if life.Err() != nil {
						release()
						sourceRelease()
						return nil, false
					}
					sessions.Add(1)
					c.udpSessions.Add(1)
					peak(&c.udpActive, &c.udpPeak)
					var once sync.Once
					return func() { once.Do(func() { dec(&c.udpActive); release(); sourceRelease(); sessions.Done() }) }, true
				},
				Report: func(code string, n uint64) {
					switch code {
					case "out":
						c.udpPacketsOut.Add(1)
						c.udpBytesOut.Add(n)
					case "in":
						c.udpPacketsIn.Add(1)
						c.udpBytesIn.Add(n)
					case "drop":
						c.udpDrops.Add(1)
					case "amplification":
						c.udpDrops.Add(1)
						c.udpAmplificationRejected.Add(1)
					case "admitted":
						c.admitted.Add(1)
					case "failed":
						c.unavailable.Add(1)
					}
				},
			}
			if e = dispatcher.DispatchDatagram(runtime.WithDatagramAdmission(life, a), lease, source, buf[:n]); e != nil {
				c.udpDrops.Add(1)
			} else {
				c.dispatched.Add(1)
			}
		}
	}()
	return nil
}
