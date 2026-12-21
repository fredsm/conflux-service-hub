package netguard

import (
	"encoding/json"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSourceGroupingAndRelease(t *testing.T) {
	l := DefaultLimits()
	l.SourceStreams = 1
	l.SourceDatagrams = 1
	l.SourceStreamAttempts = 3
	g := New(l)
	now := time.Unix(100, 0)
	a := netip.MustParseAddr("192.0.2.1")
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	release, ok := g.ReserveStream(a, now)
	if !ok {
		t.Fatal("first stream")
	}
	if _, ok = g.ReserveStream(mapped, now); ok {
		t.Fatal("mapped address bypassed cap")
	}
	d, ok := g.ReserveDatagram(mapped, now)
	if !ok {
		t.Fatal("independent datagram capacity")
	}
	if _, ok = g.ReserveDatagram(a, now); ok {
		t.Fatal("datagram cap bypassed")
	}
	release()
	release()
	d()
	d()
	release, ok = g.ReserveStream(a, now)
	if !ok {
		t.Fatal("released stream unavailable")
	}
	release()
	if _, ok = g.ReserveStream(a, now); ok {
		t.Fatal("source attempt budget exceeded")
	}
	x := netip.MustParseAddr("2001:db8:1:2::10")
	y := netip.MustParseAddr("2001:db8:1:2::20")
	release, ok = g.ReserveStream(x, now)
	if !ok {
		t.Fatal("IPv6")
	}
	if _, ok = g.ReserveStream(y, now); ok {
		t.Fatal("IPv6 /64 bypassed cap")
	}
	release()
	if _, ok = g.ReserveStream(netip.IPv6Unspecified(), now); ok {
		t.Fatal("invalid source")
	}
	if s := g.Snapshot(now); s.ActiveStreams != 0 || s.ActiveDatagrams != 0 || s.TrackedSources != 2 || s.SourceSessionRejected != 3 || s.SourceRateRejected != 1 || s.InvalidSource != 1 {
		t.Fatal(s)
	}
	b, _ := json.Marshal(g.Snapshot(now))
	if strings.Contains(string(b), "192.0.2.") || strings.Contains(string(b), "2001:db8") {
		t.Fatal("address leaked")
	}
}

func TestBoundedTableAndGlobalRate(t *testing.T) {
	l := DefaultLimits()
	l.Sources = 2
	l.PacketAttempts = 3
	l.SourcePacketAttempts = 2
	g := New(l)
	now := time.Unix(100, 0)
	a, b, c := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	release, ok := g.ReserveStream(a, now)
	if !ok {
		t.Fatal("stream")
	}
	if !g.PermitPacket(b, now) || !g.PermitPacket(b, now) || g.PermitPacket(b, now) {
		t.Fatal("packet cap")
	}
	if g.PermitPacket(c, now) {
		t.Fatal("global rate")
	}
	if g.PermitPacket(c, now.Add(time.Second)) {
		t.Fatal("full source table")
	}
	later := now.Add(61 * time.Second)
	if !g.PermitPacket(c, later) {
		t.Fatal("idle entry not reclaimed")
	}
	if s := g.Snapshot(later); s.TrackedSources != 2 || s.SourceTableRejected != 1 || s.GlobalRateRejected != 1 || s.SourceRateRejected != 1 || s.ActiveStreams != 1 {
		t.Fatal(s)
	}
	release()
	if s := g.Snapshot(later.Add(time.Second)); s.TrackedSources != 1 || s.ActiveStreams != 0 {
		t.Fatal(s)
	}
}

func TestHandshakeAndConcurrentReservations(t *testing.T) {
	l := DefaultLimits()
	l.Handshakes = 1
	l.SourceStreams = 2
	l.SourceDatagrams = 2
	g := New(l)
	now := time.Unix(100, 0)
	h, ok := g.ReserveHandshake()
	if !ok {
		t.Fatal("handshake")
	}
	if _, ok = g.ReserveHandshake(); ok {
		t.Fatal("handshake limit")
	}
	h()
	h()
	var wg sync.WaitGroup
	a := netip.MustParseAddr("192.0.2.1")
	for i := 0; i < 128; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, ok := g.ReserveStream(a, now); ok {
				r()
				r()
			}
			if r, ok := g.ReserveDatagram(a, now); ok {
				r()
				r()
			}
			if r, ok := g.ReserveHandshake(); ok {
				r()
				r()
			}
		}()
	}
	wg.Wait()
	if s := g.Snapshot(now); s.ActiveStreams != 0 || s.ActiveDatagrams != 0 || s.ActiveHandshakes != 0 || s.SourceRateRejected == 0 || s.HandshakeRejected == 0 {
		t.Fatal(s)
	}
}
