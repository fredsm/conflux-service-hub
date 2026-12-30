package dataplane

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/netguard"
	"github.com/fredsm/conflux-service-hub/internal/transport"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	http3PreviewPacketsPerSecond      = 4000
	http3PreviewRequestsPerConnection = 8
	http3PreviewPathCheckInterval     = 250 * time.Millisecond
)

// http3Peer accepts only the loopback preview's real UDP endpoint. Normalize
// Go's IPv4-mapped address representation without accepting scoped IPv6.
func http3Peer(a net.Addr) (netip.AddrPort, bool) {
	udp, ok := a.(*net.UDPAddr)
	if !ok || udp == nil || udp.Port < 1 || udp.Port > 65535 || udp.Zone != "" {
		return netip.AddrPort{}, false
	}
	p := udp.AddrPort()
	ip := p.Addr().Unmap()
	if !ip.IsLoopback() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, p.Port()), true
}

func http3RequestPeer(raw string) (netip.AddrPort, bool) {
	p, err := netip.ParseAddrPort(raw)
	if err != nil || p.Port() == 0 || p.Addr().Zone() != "" || !p.Addr().Unmap().IsLoopback() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(p.Addr().Unmap(), p.Port()), true
}

type http3LeaseKey struct{}

type http3PeerLease struct {
	peer          netip.AddrPort
	handshakeDone func()
	requests      chan struct{}
	conn          atomic.Pointer[quic.Conn]
	rejected      atomic.Bool
 handshakeObserved atomic.Bool
	counter       *listenerCounters
}

// Exactly one terminal outcome for an admitted handshake. Pre-admission
// budget refusals are counted separately and never counted as started.
func (l *http3PeerLease) finishHandshake(valid bool){
 if l.handshakeObserved.CompareAndSwap(false,true){
  if valid{l.counter.quicHandshakeValidated.Add(1)}else{l.counter.quicHandshakeIncomplete.Add(1)}
 }
}

func http3Lease(ctx context.Context) *http3PeerLease {
	lease, _ := ctx.Value(http3LeaseKey{}).(*http3PeerLease)
	return lease
}

// A path mismatch is terminal for the admitted connection. Do not allow a
// migrated connection to inherit the original source's admission budget.
func (l *http3PeerLease) check() bool {
	if l == nil || l.rejected.Load() {
		return false
	}
	conn := l.conn.Load()
	if conn == nil || conn.Context().Err() != nil {
		return false
	}
	peer, ok := http3Peer(conn.RemoteAddr())
	if !ok || peer != l.peer {
		l.reject()
		return false
	}
	return true
}

func (l *http3PeerLease) reject() {
	if l.rejected.CompareAndSwap(false, true) {
		l.counter.quicPathRejected.Add(1)
		l.counter.abuseRejected.Add(1)
		if conn := l.conn.Load(); conn != nil {
			_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeGeneralProtocolError), "")
		}
	}
}

// A single bounded endpoint table per enabled listener contains only peers
// that passed library address-token validation and connection admission.
// It is not a connection-ID parser or an unrestricted migration allowlist.
type http3PeerGate struct {
	mu      sync.Mutex
	peers   map[netip.AddrPort]int
	leases  map[*http3PeerLease]struct{}
	guard   *netguard.Guard
	counter *listenerCounters
	window  time.Time
	packets int
}

func newHTTP3PeerGate(guard *netguard.Guard, counter *listenerCounters) *http3PeerGate {
	return &http3PeerGate{peers: make(map[netip.AddrPort]int), leases: make(map[*http3PeerLease]struct{}), guard: guard, counter: counter}
}

func (g *http3PeerGate) register(l *http3PeerLease) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.peers[l.peer]++
	g.leases[l] = struct{}{}
}

func (g *http3PeerGate) release(l *http3PeerLease) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.leases[l]; !ok {
		return
	}
	delete(g.leases, l)
	if g.peers[l.peer] <= 1 {
		delete(g.peers, l.peer)
	} else {
		g.peers[l.peer]--
	}
}

func (g *http3PeerGate) known(peer netip.AddrPort) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.peers[peer] != 0
}

func (g *http3PeerGate) drop(path bool) {
	g.counter.quicPacketRejected.Add(1)
	g.counter.abuseRejected.Add(1)
	if path {
		g.counter.quicPathPacketRejected.Add(1)
	}
}

// Packet rate limits run before quic-go parses even Initial packets. Count
// every valid loopback datagram against a local ceiling and the existing
// shared source/global rate limits; no peer-port keyed rate table.
func (g *http3PeerGate) permit(peer netip.AddrPort, short bool, now time.Time) bool {
	g.mu.Lock()
	if g.window.IsZero() || now.Sub(g.window) >= time.Second {
		g.window, g.packets = now, 0
	}
	if g.packets >= http3PreviewPacketsPerSecond {
		g.mu.Unlock()
		g.drop(false)
		return false
	}
	g.packets++
	known := g.peers[peer] != 0
	g.mu.Unlock()
	if !g.guard.PermitPacket(peer.Addr(), now) {
		g.drop(false)
		return false
	}
	if short && !known {
		g.drop(true)
		return false
	}
	return true
}

// Monitor the actual connection path even between requests and during
// blocked I/O. There is one ticker per opted-in listener, not per connection.
// Copy a bounded stack snapshot before calling into quic-go.
func (g *http3PeerGate) monitor(ctx context.Context) {
	ticker := time.NewTicker(http3PreviewPathCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			var leases [http3PreviewConnections]*http3PeerLease
			g.mu.Lock()
			i := 0
			for l := range g.leases {
				if i == len(leases) {
					break
				}
				leases[i] = l
				i++
			}
			g.mu.Unlock()
			for _, l := range leases[:i] {
				if l.conn.Load() != nil {
					l.check()
				}
			}
		}
	}
}

// http3PacketConn intentionally exposes only net.PacketConn, not raw/OOB
// access that would allow batch reads to bypass admission. One fixed receive
// scratch buffer per opted-in listener prevents accepting truncated packets.
// quic-go owns its single reader.
type http3PacketConn struct {
	net.PacketConn
	gate    *http3PeerGate
	scratch []byte
}

func (p *http3PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := p.PacketConn.ReadFrom(p.scratch)
		if err != nil {
			return 0, addr, err
		}
		peer, ok := http3Peer(addr)
		if !ok {
			p.gate.drop(false)
			continue
		}
		if n == 0 {
			if p.gate.permit(peer, false, time.Now()) {
				p.gate.drop(false)
			}
			continue
		}
		// The high header-form bit is all we inspect; QUIC validation stays
		// in the library. Long-header Initial/Retry work stays rate limited.
		if !p.gate.permit(peer, p.scratch[0]&0x80 == 0, time.Now()) {
			continue
		}
		if n > len(b) {
			p.gate.drop(false)
			continue
		}
		copy(b, p.scratch[:n])
 p.gate.counter.quicPacketsRead.Add(1)
 p.gate.counter.quicBytesRead.Add(uint64(n))
		return n, addr, nil
	}
}

func (p *http3PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	peer, ok := http3Peer(addr)
	if !ok || len(b) == 0 {
		p.gate.drop(false)
		return len(b), nil
	}
	if b[0]&0x80 == 0 && !p.gate.known(peer) {
		// Never send short-header probes/data to a new unadmitted tuple.
		// Simulate packet loss rather than killing unrelated connections.
		p.gate.drop(true)
		return len(b), nil
	}
	n,err:=p.PacketConn.WriteTo(b,addr)
 if n>0{p.gate.counter.quicPacketsWritten.Add(1);p.gate.counter.quicBytesWritten.Add(uint64(n))}
 return n,err
}

// The normal QUIC listener returns completed handshakes. Revalidate actual
// TLS/authentication mode and the pinned endpoint before HTTP/3 processes
// control streams. The handshake reservation is released here or on failure.
type http3CheckedListener struct {
	*quic.Listener
	requireMTLS bool
	counter     *listenerCounters
}

func (l *http3CheckedListener) Accept(ctx context.Context) (*quic.Conn, error) {
	for {
		conn, err := l.Listener.Accept(ctx)
		if err != nil {
			return nil, err
		}
		lease := http3Lease(conn.Context())
		if lease == nil {
			l.counter.quicHandshakeRejected.Add(1)
			_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeGeneralProtocolError), "")
			continue
		}
		state := conn.ConnectionState()
		lease.conn.Store(conn)
		lease.handshakeDone()
		if !transport.ValidHTTP3Peer(&state.TLS, l.requireMTLS) || state.Used0RTT || state.SupportsDatagrams.Local || state.SupportsStreamResetPartialDelivery.Local {
			l.counter.quicHandshakeRejected.Add(1)
			l.counter.tlsGuardRejected.Add(1)
			_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeGeneralProtocolError), "")
			continue
		}
		if !lease.check() {
			continue
		}
		lease.finishHandshake(true)
        return conn, nil
	}
}

// Guard application streaming without exposing the underlying response
// writer/QUIC stream (which could evade the peer checks). Existing handlers
// keep the ResponseController deadline and Flush capabilities.
type http3GuardedWriter struct {
	w     http.ResponseWriter
	lease *http3PeerLease
}

func (w *http3GuardedWriter) Header() http.Header { return w.w.Header() }
func (w *http3GuardedWriter) WriteHeader(status int) {
	if w.lease.check() {
		w.w.WriteHeader(status)
	}
}
func (w *http3GuardedWriter) Write(b []byte) (int, error) {
	if !w.lease.check() {
		return 0, connectivity.ErrInvalid
	}
	n, err := w.w.Write(b)
	if !w.lease.check() {
		return n, connectivity.ErrInvalid
	}
	return n, err
}
func (w *http3GuardedWriter) Flush() { _ = w.FlushError() }
func (w *http3GuardedWriter) FlushError() error {
	if !w.lease.check() {
		return connectivity.ErrInvalid
	}
	return http.NewResponseController(w.w).Flush()
}
func (w *http3GuardedWriter) SetReadDeadline(t time.Time) error {
	if !w.lease.check() {
		return connectivity.ErrInvalid
	}
	return http.NewResponseController(w.w).SetReadDeadline(t)
}
func (w *http3GuardedWriter) SetWriteDeadline(t time.Time) error {
	if !w.lease.check() {
		return connectivity.ErrInvalid
	}
	return http.NewResponseController(w.w).SetWriteDeadline(t)
}

type http3GuardedBody struct {
	io.ReadCloser
	lease *http3PeerLease
}

func (b *http3GuardedBody) Read(p []byte) (int, error) {
	if !b.lease.check() {
		return 0, connectivity.ErrInvalid
	}
	n, err := b.ReadCloser.Read(p)
	if !b.lease.check() {
		return 0, connectivity.ErrInvalid
	}
	return n, err
}
