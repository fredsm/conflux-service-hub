package dataplane

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/netguard"
)

func TestHTTP3PreviewPeerGate(t *testing.T) {
	limits := netguard.DefaultLimits()
	limits.SourcePacketAttempts = 6
	counter := &listenerCounters{}
	g := newHTTP3PeerGate(netguard.New(limits), counter)
	a := netip.MustParseAddrPort("127.0.0.1:1234")
	b := netip.MustParseAddrPort("127.0.0.1:1235")
	now := time.Now()
	if g.permit(a, true, now) {
		t.Fatal("unverified short header admitted")
	}
	if !g.permit(a, false, now) {
		t.Fatal("initial blocked")
	}
	l1, l2 := &http3PeerLease{peer: a}, &http3PeerLease{peer: a}
	g.register(l1)
	g.register(l2)
	if !g.permit(a, true, now) || g.permit(b, true, now) {
		t.Fatal("peer fence failed")
	}
	g.release(l1)
	if !g.permit(a, true, now) {
		t.Fatal("shared source released early")
	}
	g.release(l2)
	if g.permit(a, true, now) {
		t.Fatal("released endpoint admitted")
	}
	if g.permit(b, false, now) {
		t.Fatal("changed port bypassed shared packet budget")
	}
	if !g.permit(b, false, now.Add(2*time.Second)) {
		t.Fatal("packet budget did not recover")
	}
	if counter.quicPathPacketRejected.Load() != 3 || counter.quicPacketRejected.Load() != 4 {
		t.Fatal("bad rejection metrics")
	}
	for _, raw := range []string{"192.0.2.1:80", "127.0.0.1:0", "[::1%lo]:90", "malformed"} {
		if _, ok := http3RequestPeer(raw); ok {
			t.Fatalf("invalid peer %s", raw)
		}
	}
	if peer, ok := http3Peer(&net.UDPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 1234}); !ok || peer != a {
		t.Fatal("canonical endpoint mismatch")
	}
}

func TestHTTP3PreviewPacketFence(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	counter := &listenerCounters{}
	g := newHTTP3PeerGate(netguard.New(netguard.DefaultLimits()), counter)
	w := &http3PacketConn{PacketConn: server, gate: g, scratch: make([]byte, 65536)}
	if err = server.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	send := func(b []byte) {
		t.Helper()
		if _, err := client.WriteTo(b, server.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	send([]byte{0x40, 1})
	send([]byte{0xc0, 2})
	buf := make([]byte, 1200)
	n, _, err := w.ReadFrom(buf)
	if err != nil || n != 2 || buf[0] != 0xc0 {
		t.Fatalf("unverified source short header was not dropped: %d %v", n, err)
	}
	peer, ok := http3Peer(client.LocalAddr())
	if !ok {
		t.Fatal("invalid client socket")
	}
	l := &http3PeerLease{peer: peer}
	g.register(l)
	send([]byte{0x40, 3})
	n, _, err = w.ReadFrom(buf)
	if err != nil || n != 2 || buf[1] != 3 {
		t.Fatalf("verified source not admitted: %d %v", n, err)
	}
	g.release(l)
	if _, err := w.WriteTo([]byte{0x40, 4}, client.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteTo([]byte{0xc0, 5}, client.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err = client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	n, _, err = client.ReadFrom(buf)
	if err != nil || n != 2 || buf[1] != 5 {
		t.Fatalf("unverified outbound short header not blocked: %d %v", n, err)
	}
	if counter.quicPathPacketRejected.Load() != 2 {
		t.Fatal("missing rejection counters")
	}
}

func TestHTTP3PreviewHandshakeAccounting(t *testing.T) {
 c:=&listenerCounters{}
 validated:=&http3PeerLease{counter:c}
 validated.finishHandshake(true)
 validated.finishHandshake(false)
 incomplete:=&http3PeerLease{counter:c}
 incomplete.finishHandshake(false)
 incomplete.finishHandshake(true)
 got:=c.snapshot()
 if got.QUICHandshakeValidated!=1||got.QUICHandshakeIncomplete!=1{t.Fatalf("nonexclusive handshake outcomes %+v",got)}
}
