package dataplane

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/netbudget"
	"github.com/fredsm/conflux-service-hub/internal/netguard"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func bareNetworkManager() *Manager {
	return &Manager{live: map[string]*liveListener{}, wake: make(chan struct{}, 1), netBudget: netbudget.New(netbudget.DefaultLimits()), netGuard: netguard.New(netguard.DefaultLimits())}
}
func networkTestPlan(t *testing.T, protocol string) store.ListenerPlan {
	t.Helper()
	return store.ListenerPlan{ID: "edge", Generation: "test-generation", Listener: connectivity.Listener{Protocol: protocol, Address: freeAddress(t), Enabled: true, Network: &connectivity.NetworkListener{SourceCIDRs: []string{"127.0.0.1/32"}}}}
}
func waitNetworkDone(t *testing.T, l *liveListener) {
	t.Helper()
	select {
	case <-l.done:
	case <-time.After(5 * time.Second):
		t.Fatal("network listener did not retire")
	}
}
func TestNetworkStreamDrainAndAbort(t *testing.T) {
	for _, graceful := range []bool{true, false} {
		m := bareNetworkManager()
		p := networkTestPlan(t, connectivity.TCPProtocol)
		entered := make(chan struct{})
		counter := &listenerCounters{}
		if e := m.startNetworkStream(context.Background(), p, 1, counter, func(ctx context.Context, c net.Conn) { close(entered); _, _ = io.Copy(c, c) }); e != nil {
			t.Fatal(e)
		}
		l := m.live[p.ID]
		defer l.stopNetwork()
		c, e := net.DialTimeout("tcp", p.Listener.Address, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("session never started")
		}
		if m.netBudget.Snapshot().ActiveStreams != 1 {
			t.Fatal("missing reservation")
		}
		if graceful {
			l.drainNetwork()
			checkClosed(t, p.Listener.Address)
			if _, e = io.WriteString(c, "ok"); e != nil {
				t.Fatal(e)
			}
			b := make([]byte, 2)
			if _, e = io.ReadFull(c, b); e != nil || string(b) != "ok" {
				t.Fatal(string(b), e)
			}
			c.Close()
		} else {
			l.stopNetwork()
			if _, e = c.Read(make([]byte, 1)); e == nil {
				t.Fatal("aborted session still open")
			}
		}
		waitNetworkDone(t, l)
		if s := m.netBudget.Snapshot(); s.ActiveSessions != 0 || s.ReservedBufferBytes != 0 {
			t.Fatal("reservation leaked", s)
		}
		if counter.activeConnections.Load() != 0 {
			t.Fatal("listener connection leaked")
		}
	}
}
func TestNetworkStreamRejectsBudgetBeforeDispatch(t *testing.T) {
	m := bareNetworkManager()
	m.netBudget = netbudget.New(netbudget.Limits{Sessions: 1, StreamSessions: 1, DatagramSessions: 1, BufferBytes: netbudget.StreamBufferBytes, DestinationSetups: 1})
	release, ok := m.netBudget.Reserve(netbudget.Datagram, 1)
	if !ok {
		t.Fatal("reserve")
	}
	defer release()
	p := networkTestPlan(t, connectivity.ForwardProxyProtocol)
	counter := &listenerCounters{}
	entered := make(chan struct{}, 1)
	if e := m.startNetworkStream(context.Background(), p, 2, counter, func(context.Context, net.Conn) { entered <- struct{}{} }); e != nil {
		t.Fatal(e)
	}
	l := m.live[p.ID]
	defer l.stopNetwork()
	c, e := net.DialTimeout("tcp", p.Listener.Address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, e = c.Read(make([]byte, 1)); e == nil {
		t.Fatal("rejected socket still open")
	}
	c.Close()
	select {
	case <-entered:
		t.Fatal("budget exhaustion dispatched session")
	default:
	}
	if counter.unavailable.Load() == 0 || m.netBudget.Snapshot().SessionRejected == 0 {
		t.Fatal("missing rejection")
	}
	release()
	c, e = net.DialTimeout("tcp", p.Listener.Address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("budget not reusable")
	}
	l.stopNetwork()
	waitNetworkDone(t, l)
	if s := m.netBudget.Snapshot(); s.ActiveSessions != 0 || s.ReservedBufferBytes != 0 {
		t.Fatal(s)
	}
}

func TestNetworkSourceLimitAcrossListeners(t *testing.T) {
	m := bareNetworkManager()
	limits := netguard.DefaultLimits()
	limits.SourceStreams = 1
	m.netGuard = netguard.New(limits)
	first := networkTestPlan(t, connectivity.TCPProtocol)
	entered := make(chan struct{})
	if e := m.startNetworkStream(context.Background(), first, 2, &listenerCounters{}, func(ctx context.Context, c net.Conn) { close(entered); _, _ = io.Copy(c, c) }); e != nil {
		t.Fatal(e)
	}
	a := m.live[first.ID]
	defer a.stopNetwork()
	x, e := net.DialTimeout("tcp", first.Listener.Address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer x.Close()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first listener unavailable")
	}
	second := networkTestPlan(t, connectivity.ForwardProxyProtocol)
	second.ID = "second"
	calls := make(chan struct{}, 1)
	counter := &listenerCounters{}
	if e = m.startNetworkStream(context.Background(), second, 2, counter, func(context.Context, net.Conn) { calls <- struct{}{} }); e != nil {
		t.Fatal(e)
	}
	b := m.live[second.ID]
	defer b.stopNetwork()
	y, e := net.DialTimeout("tcp", second.Listener.Address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	y.SetDeadline(time.Now().Add(2 * time.Second))
	if _, e = y.Read(make([]byte, 1)); e == nil {
		t.Fatal("second session accepted")
	}
	y.Close()
	if counter.abuseRejected.Load() != 1 || m.netGuard.Snapshot(time.Now()).SourceSessionRejected != 1 {
		t.Fatal("rejection not counted")
	}
	select {
	case <-calls:
		t.Fatal("source limit bypassed")
	default:
	}
	a.stopNetwork()
	waitNetworkDone(t, a)
	y, e = net.DialTimeout("tcp", second.Listener.Address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer y.Close()
	select {
	case <-calls:
	case <-time.After(2 * time.Second):
		t.Fatal("source capacity not reclaimed")
	}
	b.stopNetwork()
	waitNetworkDone(t, b)
	if s := m.netGuard.Snapshot(time.Now()); s.ActiveStreams != 0 || s.ActiveDatagrams != 0 {
		t.Fatal(s)
	}
}

func TestNetworkSourceCIDRBeforeGuard(t *testing.T) {
	m := bareNetworkManager()
	p := networkTestPlan(t, connectivity.TCPProtocol)
	p.Listener.Network.SourceCIDRs = []string{"192.0.2.0/24"}
	counter := &listenerCounters{}
	called := make(chan struct{}, 1)
	if e := m.startNetworkStream(context.Background(), p, 2, counter, func(context.Context, net.Conn) { called <- struct{}{} }); e != nil {
		t.Fatal(e)
	}
	l := m.live[p.ID]
	defer l.stopNetwork()
	x, e := net.DialTimeout("tcp", p.Listener.Address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	x.SetDeadline(time.Now().Add(2 * time.Second))
	if _, e = x.Read(make([]byte, 1)); e == nil {
		t.Fatal("source denied connection remained open")
	}
	x.Close()
	select {
	case <-called:
		t.Fatal("denied source dispatched")
	default:
	}
	if counter.authDenied.Load() != 1 || m.netGuard.Snapshot(time.Now()).TrackedSources != 0 || m.netBudget.Snapshot().PeakSessions != 0 {
		t.Fatal("denied source used admission capacity")
	}
	l.stopNetwork()
	waitNetworkDone(t, l)
}
