package dataplane

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/ingress"
	"github.com/fredsm/conflux-service-hub/internal/netbudget"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

// openTCPListener is used for both HTTP and network-stream ingress. The
// trusted deployment opt-in controls only who owns the listening socket.
func (m *Manager) openTCPListener(ctx context.Context, p store.ListenerPlan) (net.Listener, ingress.OwnerListener, error) {
	address, err := netip.ParseAddrPort(p.Listener.Address)
	if err != nil {
		return nil, nil, err
	}
	network := "tcp4"
	if address.Addr().Is6() {
		network = "tcp6"
	}
	if m.planOwner(p) == "independent" {
		child, err := ingress.Listen(ctx, network, p.Listener.Address)
		if err != nil {
			return nil, nil, err
		}
		return child, child, nil
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, network, p.Listener.Address)
	return l, nil, err
}

// startNetworkStream centralizes accepted socket ownership and reservation
// before TLS, authorization or upstream dialing. A process death or security
// generation retirement cancels every session; intentional shutdown may
// drain already accepted streams without granting additional accept credits.
func (m *Manager) startNetworkStream(ctx context.Context, p store.ListenerPlan, limit int, counter *listenerCounters, serve func(context.Context, net.Conn)) error {
	raw, process, err := m.openTCPListener(ctx, p)
	if err != nil {
		return err
	}
	listener := newBoundedListener(raw, limit, counter)
	life, cancel := context.WithCancel(context.Background())
	var draining atomic.Bool
	var closeOnce sync.Once
	closeAccept := func() { closeOnce.Do(func() { _ = listener.Close() }) }
	abort := func() { cancel(); closeAccept() }
	drain := func() { draining.Store(true); closeAccept() }
	live := &liveListener{plan: p, done: make(chan struct{}), owner: m.planOwner(p), stopNetwork: abort, drainNetwork: drain, process: process, started: time.Now().UTC()}
	if process != nil {
		live.ownerDone = process.Done()
		live.pid = process.PID()
	}
	m.live[p.ID] = live
	go func() {
		var wg sync.WaitGroup
		defer func() {
			if !draining.Load() {
				abort()
			} else {
				closeAccept()
			}
			wg.Wait()
			cancel()
			close(live.done)
			m.Notify()
		}()
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			if life.Err() != nil || draining.Load() {
				conn.Close()
				return
			}
			remote, valid := conn.RemoteAddr().(*net.TCPAddr)
			if !valid || remote.Port == 0 || !store.TCPSourceAllowed(p.Listener, remote.AddrPort().Addr()) {
				counter.authDenied.Add(1)
				conn.Close()
				continue
			}
			sourceRelease, ok := m.netGuard.ReserveStream(remote.AddrPort().Addr(), time.Now())
			if !ok {
				counter.abuseRejected.Add(1)
				conn.Close()
				continue
			}
			release, ok := m.netBudget.Reserve(netbudget.Stream, netbudget.StreamBufferBytes)
			if !ok {
				counter.unavailable.Add(1)
				sourceRelease()
				conn.Close()
				continue
			}
			if life.Err() != nil || draining.Load() {
				conn.Close()
				release()
				sourceRelease()
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer release()
				defer sourceRelease()
				defer c.Close()
				stop := context.AfterFunc(life, func() { c.Close() })
				defer stop()
				if life.Err() == nil {
					serve(life, c)
				}
			}(conn)
		}
	}()
	return nil
}

// Shutdown stops new acceptance, gives TCP sessions a short bounded grace
// interval, then cancels. UDP uses immediate cancellation because there is no
// stream EOF or transport-level drain. Security retirements never drain.
func drainNetwork(ctx context.Context, l *liveListener) {
	if l.drainNetwork == nil {
		l.stopNetwork()
		return
	}
	l.drainNetwork()
	grace := 3 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		grace = min(grace, max(0, time.Until(deadline)/2))
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-l.done:
	case <-timer.C:
	case <-ctx.Done():
	}
	l.stopNetwork()
}
