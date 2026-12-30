package dataplane

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/netbudget"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/transport"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	http3PreviewConnections      = 16
 http3PreviewStreams = 8
	http3PreviewConnectionWeight = 1 << 20
)

func http3ServerConfig() *quic.Config {
	return &quic.Config{
		Allow0RTT: false, EnableDatagrams: false, EnableStreamResetPartialDelivery: false,
		HandshakeIdleTimeout: 3 * time.Second,
		MaxIdleTimeout:       30 * time.Second,
		MaxIncomingStreams:   http3PreviewStreams, MaxIncomingUniStreams: 4,
		InitialStreamReceiveWindow: 64 << 10, MaxStreamReceiveWindow: 256 << 10,
		InitialConnectionReceiveWindow: 256 << 10, MaxConnectionReceiveWindow: 512 << 10,
	}
}

// The native HTTP/3 adapter admits only fully authenticated TLS 1.3 transport
// state. It does not perform application authorization; the very same
// service handler used for TCP owns route policy, identity and dispatch.
func http3ServiceHandler(next http.Handler, counter *listenerCounters, requireMTLS bool, budget *netbudget.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		counter.quicRequests.Add(1)
        lease := http3Lease(r.Context())
		peer, ok := http3RequestPeer(r.RemoteAddr)
		if lease == nil || !ok || peer != lease.peer || !lease.check() {
			if lease != nil {
				lease.reject()
			}
			counter.quicRequestRejected.Add(1)
			serviceError(w, http.StatusForbidden, "https_required")
			return
		}
		if r.ProtoMajor != 3 || !transport.ValidHTTP3Peer(r.TLS, requireMTLS) {
			counter.tlsGuardRejected.Add(1)
			serviceError(w, http.StatusForbidden, "https_required")
			return
		}
		// This version of quic-go can advertise extended CONNECT internally;
		// Conflux never grants a stream upgrade, CONNECT or datagram tunnel.
		if r.Method == http.MethodConnect {
			counter.rejected("method_not_allowed")
			serviceError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		select {
		case lease.requests <- struct{}{}:
			defer func() { <-lease.requests }()
		default:
			counter.quicRequestRejected.Add(1)
			counter.abuseRejected.Add(1)
			w.Header().Set("Retry-After", "1")
			serviceError(w, http.StatusServiceUnavailable, "overloaded")
			return
		}
		release, ok := budget.Reserve(netbudget.Stream, netbudget.StreamBufferBytes)
		if !ok {
			counter.quicRequestRejected.Add(1)
			counter.unavailable.Add(1)
			serviceError(w, http.StatusServiceUnavailable, "overloaded")
			return
		}
		defer release()
        peak(&counter.quicActiveStreams,&counter.quicPeakStreams)
        defer dec(&counter.quicActiveStreams)
		rc := http.NewResponseController(w)
		deadline := time.Now().Add(30 * time.Second)
		if rc.SetReadDeadline(deadline) != nil || rc.SetWriteDeadline(deadline) != nil {
			counter.unavailable.Add(1)
			serviceError(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = &http3GuardedBody{ReadCloser: r.Body, lease: lease}
		}
		next.ServeHTTP(&http3GuardedWriter{w: w, lease: lease}, r)
	})
}

// startHTTP3Pair owns both transports as one generation. The TCP listener
// has been opened but has not started accepting; bind and validate QUIC
// first so a failed UDP reservation cannot leave a TCP-only service running.
func (m *Manager) startHTTP3Pair(ctx context.Context, p store.ListenerPlan, counter *listenerCounters, tcpListener net.Listener, tcp *http.Server) error {
	addr, err := netip.ParseAddrPort(p.Listener.Address)
	if err != nil || m.http3Preview[p.ID] != p.Listener.Address || !addr.Addr().IsLoopback() || m.independent {
		return connectivity.ErrInvalid
	}
	requireMTLS := p.Listener.ClientTrustProfileID != ""
	tlsConfig, err := transport.HTTP3InboundTLS(tcp.TLSConfig, requireMTLS)
	if err != nil {
		return err
	}
	network := "udp4"
	if addr.Addr().Is6() {
		network = "udp6"
	}
	packet, err := (&net.ListenConfig{}).ListenPacket(ctx, network, addr.String())
	if err != nil {
		return err
	}
	gate := newHTTP3PeerGate(m.netGuard, counter)
	guardedPacket := &http3PacketConn{PacketConn: packet, gate: gate, scratch: make([]byte, 65536)}
	slots := make(chan struct{}, http3PreviewConnections)
	var connections sync.WaitGroup
	qt := &quic.Transport{
		Conn:                guardedPacket,
		VerifySourceAddress: func(net.Addr) bool { return true },
		ConnContext: func(life context.Context, client *quic.ClientInfo) (context.Context, error) {
			if client == nil {
				return nil, connectivity.ErrInvalid
			}
			peer, ok := http3Peer(client.RemoteAddr)
			if !ok || !client.AddrVerified {
				counter.quicHandshakeRejected.Add(1)
				counter.abuseRejected.Add(1)
				return nil, connectivity.ErrInvalid
			}
			select {
			case slots <- struct{}{}:
			default:
				counter.abuseRejected.Add(1)
				return nil, connectivity.ErrInvalid
			}
			sourceRelease, ok := m.netGuard.ReserveStream(peer.Addr(), time.Now())
			if !ok {
				<-slots
				counter.abuseRejected.Add(1)
				return nil, connectivity.ErrInvalid
			}
			budgetRelease, ok := m.netBudget.Reserve(netbudget.Stream, http3PreviewConnectionWeight)
			if !ok {
				sourceRelease()
				<-slots
				counter.unavailable.Add(1)
				return nil, connectivity.ErrInvalid
			}
			handshakeDone, ok := m.netGuard.ReserveHandshake()
			if !ok {
				budgetRelease()
				sourceRelease()
				<-slots
				counter.quicHandshakeRejected.Add(1)
				counter.abuseRejected.Add(1)
				return nil, connectivity.ErrInvalid
			}
			lease := &http3PeerLease{peer: peer, handshakeDone: handshakeDone, requests: make(chan struct{}, http3PreviewRequestsPerConnection), counter: counter}
			gate.register(lease)
			counter.beginConnection()
            counter.quicConnections.Add(1)
            peak(&counter.quicActiveConnections,&counter.quicPeakConnections)
            connections.Add(1)
			// Library cancellation covers failed handshakes as well as
			// accepted connections. No per-packet or per-stream Go queue.
			context.AfterFunc(life, func() {
				handshakeDone()
				gate.release(lease)
				dec(&counter.activeConnections)
                dec(&counter.quicActiveConnections)
                lease.finishHandshake(false)
                budgetRelease()
				sourceRelease()
				<-slots
				connections.Done()
			})
			return context.WithValue(life, http3LeaseKey{}, lease), nil
		},
	}
	ql, err := qt.Listen(tlsConfig, http3ServerConfig())
	if err != nil {
		_ = packet.Close()
		_ = qt.Close()
		return err
	}
	h3 := &http3.Server{
		Handler:         http3ServiceHandler(tcp.Handler, counter, requireMTLS, m.netBudget),
		EnableDatagrams: false, MaxHeaderBytes: 32 << 10,
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second,
	}
	// The caller explicitly owns the packet socket and transport. Both
	// servers share the manager's request gate and are retired together.
	live := &liveListener{plan: p, server: tcp, done: make(chan struct{}), owner: "embedded", started: time.Now().UTC()}
	monitorCtx, stopMonitor := context.WithCancel(context.Background())
	monitorDone := make(chan struct{})
	go func() { defer close(monitorDone); gate.monitor(monitorCtx) }()
	var stopping, draining atomic.Bool
	var stopOnce, drainOnce sync.Once
	stopped := make(chan struct{})
	drained := make(chan struct{})
	var drainErr error
	abort := func() {
		stopOnce.Do(func() {
			stopping.Store(true)
			// Never wait for uncooperative handlers while holding the manager
			// lock. The caller's deadline bounds waiting on live.done.
			go func() {
				stopMonitor()
				_ = tcpListener.Close()
				_ = tcp.Close()
				_ = packet.Close()
				_ = qt.Close()
				<-monitorDone
				_ = h3.Close()
				connections.Wait()
				close(stopped)
			}()
		})
	}
	live.stopNetwork = abort
	live.shutdownHTTP = func(call context.Context) error {
		drainOnce.Do(func() {
			draining.Store(true)
			go func() {
				ends := make(chan error, 2)
				go func() { ends <- tcp.Shutdown(call) }()
				go func() { ends <- h3.Shutdown(call) }()
				defer close(drained)
				defer abort()
				for range 2 {
					select {
					case err := <-ends:
						drainErr = errors.Join(drainErr, err)
					case <-call.Done():
						drainErr = errors.Join(drainErr, call.Err())
						return
					}
				}
			}()
		})
		select {
		case <-drained:
			return drainErr
		case <-call.Done():
			abort()
			return call.Err()
		}
	}
	m.live[p.ID] = live
	exits := make(chan error, 2)
	go func() { exits <- tcp.Serve(tcpListener) }()
	go func() {
		exits <- h3.ServeListener(&http3CheckedListener{Listener: ql, requireMTLS: requireMTLS, counter: counter})
	}()
	go func() {
		for range 2 {
			<-exits
			if !stopping.Load() && !draining.Load() {
				m.Record(p.ID, "owner.exit", false)
				abort()
			}
		}
		<-stopped
		close(live.done)
		m.Notify()
	}()
	return nil
}
