package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var ErrHTTP3Unavailable = errors.New("HTTP/3 upstream unavailable")

// HTTP3UpstreamSelection is supplied only by the trusted local service plane.
// The store still validates every resource and all TLS material before use.
// Admission reserves one session, one setup and one handshake; setupDone and
// release must be idempotent. No runtime objects are allocated when disabled.
type HTTP3UpstreamSelection struct {
	ID            string
	Scope         string
	Pool          *HTTP3Pool
	ReserveStream func() (func(), bool)
	Mode          connectivity.HTTPUpstreamMode
	Lifetime      context.Context
	Admit         func() (release, setupDone func(), ok bool)
	Observe       func(string)
}
type http3UpstreamKey struct{}

func WithHTTP3Upstream(ctx context.Context, s HTTP3UpstreamSelection) context.Context {
	return context.WithValue(ctx, http3UpstreamKey{}, s)
}

// ApplyHTTP3Upstream is called on a new unused registered-origin snapshot,
// before transport timeouts and credential wrappers are applied.
func ApplyHTTP3Upstream(ctx context.Context, id string, u connectivity.Upstream, client *http.Client) error {
	return ApplyHTTP3UpstreamVersion(ctx, id, u, client, "")
}

func HTTP3UpstreamSelected(ctx context.Context) bool {
	_, ok := ctx.Value(http3UpstreamKey{}).(HTTP3UpstreamSelection)
	return ok
}

func ApplyHTTP3UpstreamVersion(ctx context.Context, id string, u connectivity.Upstream, client *http.Client, generation string) error {
	s, selected := ctx.Value(http3UpstreamKey{}).(HTTP3UpstreamSelection)
	if !selected {
		return nil
	}
	if s.ID != id || client == nil || s.Admit == nil {
		return ErrEgress
	}
	deployment, err := connectivity.ParseHTTP3Deployment("", "true", "")
	if err != nil || connectivity.CheckHTTPUpstreamPlan(u, s.Mode, deployment) != nil ||
		(s.Mode != connectivity.HTTPUpstreamPreferH3 && s.Mode != connectivity.HTTPUpstreamRequireH3) {
		return ErrEgress
	}
	t, ok := client.Transport.(*originTransport)
	if !ok || t.h3 != nil || t.inner.TLSClientConfig == nil {
		return ErrTLS
	}
	base := t.inner.TLSClientConfig
	if base.ServerName != t.origin.Hostname() || base.RootCAs == nil || base.InsecureSkipVerify {
		return ErrTLS
	}
	cfg, err := HTTP3TLS(base)
	if err != nil {
		return err
	}
	cfg.WrapSession = nil
	cfg.UnwrapSession = nil
	t.h3 = &http3Outbound{selection: s, tls: cfg, generation: generation}
	return nil
}

// A connected UDP socket bounds both directions to the exact numeric
// endpoint vetted by Egress.Resolve. Only PacketConn is exposed; no OOB/raw
// operation or QUIC path probe can circumvent the address fence.
type fixedHTTP3Packet struct {
	net.PacketConn
	udp      *net.UDPConn
	peer     netip.AddrPort
	received atomic.Bool
}

func (p *fixedHTTP3Packet) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.udp.Read(b)
	if err == nil {
		p.received.Store(true)
	}
	return n, net.UDPAddrFromAddrPort(p.peer), err
}
func (p *fixedHTTP3Packet) WriteTo(b []byte, a net.Addr) (int, error) {
	peer, ok := a.(*net.UDPAddr)
	if !ok || peer == nil || peer.AddrPort() != p.peer {
		return 0, ErrEgress
	}
	return p.udp.Write(b)
}

type http3Outbound struct {
	selection  HTTP3UpstreamSelection
	tls        *tls.Config
	generation string
	used       atomic.Bool
}

func (h *http3Outbound) observe(event string) {
	if h.selection.Observe != nil {
		h.selection.Observe(event)
	}
}
func h3FallbackEligible(req *http.Request, err error, received bool) bool {
	if req.Context().Err() != nil || received || (req.Method != http.MethodGet && req.Method != http.MethodHead) ||
		(req.Body != nil && req.Body != http.NoBody) || req.ContentLength != 0 {
		return false
	}
	var timeout *quic.HandshakeTimeoutError
	var idle *quic.IdleTimeoutError
	return errors.As(err, &timeout) || errors.As(err, &idle) || errors.Is(err, syscall.ECONNREFUSED)
}

// Each request keeps its freshly validated scope. An existing connection may
// carry bounded concurrent streams only if the entire scope still matches.
// No reconnect or replay after the HTTP request begins.
func (h *http3Outbound) roundTrip(t *originTransport, req *http.Request) (resp *http.Response, err error) {
	if !h.used.CompareAndSwap(false, true) {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, ErrHTTP3Unavailable
	}
	h.observe("attempt")
	defer func() {
		if err != nil {
			h.observe("failed")
			if req.Body != nil {
				req.Body.Close()
			}
		}
	}()
	pool := h.selection.Pool
	if h.generation == "" || h.selection.Scope == "" || h.tls.VerifyConnection != nil || h.tls.VerifyPeerCertificate != nil || h.tls.GetClientCertificate != nil {
		pool = nil
	}
	end := func() {}
	if pool != nil {
		var ok bool
		end, ok = pool.begin()
		if !ok {
			h.observe("stream-rejected")
			return nil, ErrHTTP3Unavailable
		}
	}
	streamRelease := func() {}
	if h.selection.ReserveStream != nil {
		var ok bool
		streamRelease, ok = h.selection.ReserveStream()
		if !ok {
			end()
			h.observe("stream-rejected")
			return nil, ErrHTTP3Unavailable
		}
	}
	phase, stopPhase := context.WithCancel(req.Context())
	stopLife := func() bool { return false }
	if h.selection.Lifetime != nil {
		stopLife = context.AfterFunc(h.selection.Lifetime, stopPhase)
		if h.selection.Lifetime.Err() != nil {
			stopPhase()
		}
	}
	var finishOnce sync.Once
	finish := func() { finishOnce.Do(func() { stopLife(); stopPhase(); streamRelease(); end() }) }
	streaming := false
	defer func() {
		if !streaming {
			finish()
		}
	}()
	ctx, cancel := context.WithTimeout(phase, t.inner.TLSHandshakeTimeout)
	defer cancel()
	ips, err := t.egress.Resolve(ctx, t.resolver, t.origin.Hostname(), t.port)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	peer := netip.AddrPortFrom(ips[0], t.port)
	var pc *pooledHTTP3Conn
	var key http3PoolKey
	if pool != nil {
		key = makeHTTP3PoolKey(h, t, peer)
		var busy bool
		pc, busy = pool.take(key, h.tls)
		if busy {
			h.observe("stream-rejected")
			return nil, ErrHTTP3Unavailable
		}
	}
	if pc != nil {
		h.observe("reused")
	} else {
		// Setup/handshake/session budget belongs to the connection, not
		// individual streams. Stream budget is independently reserved above.
		release, setupDone, ok := h.selection.Admit()
		if !ok {
			return nil, ErrHTTP3Unavailable
		}
		network := "udp4"
		if peer.Addr().Is6() {
			network = "udp6"
		}
		udp, dialErr := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(peer))
		if dialErr != nil {
			setupDone()
			release()
			return nil, dialErr
		}
		p := &fixedHTTP3Packet{PacketConn: udp, udp: udp, peer: peer}
		tr := &quic.Transport{Conn: p}
		idle := min(3*time.Second, t.inner.TLSHandshakeTimeout/3)
		conn, dialErr := tr.Dial(ctx, net.UDPAddrFromAddrPort(peer), h.tls, &quic.Config{
			HandshakeIdleTimeout: idle, MaxIdleTimeout: 30 * time.Second,
			MaxIncomingStreams: -1, MaxIncomingUniStreams: 4,
			InitialStreamReceiveWindow: 64 << 10, MaxStreamReceiveWindow: 256 << 10,
			InitialConnectionReceiveWindow: 256 << 10, MaxConnectionReceiveWindow: 512 << 10,
			EnableDatagrams: false, Allow0RTT: false, EnableStreamResetPartialDelivery: false,
		})
		setupDone()
		if dialErr != nil {
            h.observe("handshake-failed")
            _ = p.Close()
			_ = tr.Close()
			release()
			// Both QUIC idle and handshake timeouts can occur before
			// handshake completion. No peer packet or HTTP data is allowed.
			if h.selection.Mode == connectivity.HTTPUpstreamPreferH3 && phase.Err() == nil && h3FallbackEligible(req, dialErr, p.received.Load()) {
				h.observe("fallback")
				resp, err = t.inner.RoundTrip(req.WithContext(phase))
				if err != nil {
					return nil, err
				}
				streaming = true
				context.AfterFunc(phase, finish)
				resp.Body = &http3UpstreamBody{ReadCloser: resp.Body, cleanup: finish}
				return resp, nil
			}
			return nil, dialErr
		}
		state := conn.ConnectionState()
		actual, ok := conn.RemoteAddr().(*net.UDPAddr)
		if !ok || actual.AddrPort() != peer || !state.TLS.HandshakeComplete || state.TLS.Version != tls.VersionTLS13 ||
			state.TLS.NegotiatedProtocol != "h3" || state.TLS.DidResume || len(state.TLS.VerifiedChains) == 0 ||
			state.Used0RTT || state.SupportsDatagrams.Local || state.SupportsStreamResetPartialDelivery.Local {
			h.observe("handshake-failed")
            _ = conn.CloseWithError(0x101, "")
			_ = p.Close()
			_ = tr.Close()
			release()
			return nil, ErrTLS
		}
		client := (&http3.Transport{DisableCompression: true, MaxResponseHeaderBytes: 64 << 10, EnableDatagrams: false}).NewClientConn(conn)
		pc = &pooledHTTP3Conn{conn: conn, client: client, packet: p, tr: tr, release: release, pool: pool, key: key, created: time.Now()}
		if pool != nil {
			pool.publish(pc)
		}
		context.AfterFunc(conn.Context(), pc.close)
		h.observe("connected")
	}
	// Request cancellation and idle/headers deadlines affect only this
	// stream. A successful sibling request cannot reset its idle watchdog.
	call, stopCall := context.WithCancel(phase)
	watch := newHTTP3StreamWatch(http3StreamIdle, stopCall)
 h.observe("stream-start")
	var once sync.Once
	cleanup := func(retire bool) {
		once.Do(func() {
			watch.stop()
			stopCall()
			if req.Body != nil {
				req.Body.Close()
			}
			if pool != nil {
				pool.put(pc, retire)
			} else {
				pc.close()
			}
			h.observe("stream-end")
            finish()
		})
	}
	out := req.WithContext(call)
	if out.Body != nil && out.Body != http.NoBody {
		out.Body = &http3ProgressBody{ReadCloser: out.Body, watch: watch}
	}
	timer := time.AfterFunc(t.inner.ResponseHeaderTimeout, stopCall)
	resp, err = pc.client.RoundTrip(out)
	if !timer.Stop() && err == nil {
		err = context.DeadlineExceeded
	}
	if err != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		cleanup(call.Err() == nil)
		return nil, err
	}
	if resp == nil || resp.ProtoMajor != 3 || resp.Body == nil {
		cleanup(true)
		return nil, ErrHTTP3Unavailable
	}
	watch.progress()
	streaming = true
	h.observe("response")
	// The stream context cancels QUIC's request stream; cleanup is
	// independent of the lifetimes of other requests on this connection.
	context.AfterFunc(call, func() { cleanup(false) })
	resp.Body = &http3UpstreamBody{ReadCloser: &http3ProgressBody{ReadCloser: resp.Body, watch: watch}, cleanup: func() { cleanup(false) }}
	return resp, nil
}

type http3UpstreamBody struct {
	io.ReadCloser
	cleanup func()
}

func (b *http3UpstreamBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.cleanup()
	}
	return n, err
}
func (b *http3UpstreamBody) Close() error {
	err := b.ReadCloser.Close()
	b.cleanup()
	return err
}
