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
	ID       string
	Mode     connectivity.HTTPUpstreamMode
	Lifetime context.Context
	Admit    func() (release, setupDone func(), ok bool)
	Observe  func(string)
}
type http3UpstreamKey struct{}

func WithHTTP3Upstream(ctx context.Context, s HTTP3UpstreamSelection) context.Context {
	return context.WithValue(ctx, http3UpstreamKey{}, s)
}

// ApplyHTTP3Upstream is called on a new unused registered-origin snapshot,
// before transport timeouts and credential wrappers are applied.
func ApplyHTTP3Upstream(ctx context.Context, id string, u connectivity.Upstream, client *http.Client) error {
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
	t.h3 = &http3Outbound{selection: s, tls: cfg}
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
	selection HTTP3UpstreamSelection
	tls       *tls.Config
	used      atomic.Bool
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
	return errors.As(err, &timeout) || errors.Is(err, syscall.ECONNREFUSED)
}

// roundTrip creates exactly one short-lived connection per freshly
// authorized snapshot. Using ClientConn directly avoids the HTTP/3
// Transport's automatic reconnect/replay logic. No Alt-Svc, proxy,
// alternate authority, early dialing, or retries after HTTP transmission.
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
	release, setupDone, ok := h.selection.Admit()
	if !ok {
		return nil, ErrHTTP3Unavailable
	}
	defer setupDone()
	owned := true
	defer func() {
		if owned {
			release()
		}
	}()
	phase, stopPhase := context.WithCancel(req.Context())
	stopLife := func() bool { return false }
	if h.selection.Lifetime != nil {
		stopLife = context.AfterFunc(h.selection.Lifetime, stopPhase)
		if h.selection.Lifetime.Err() != nil {
			stopPhase()
		}
	}
	streaming := false
	defer func() {
		if !streaming {
			stopLife()
			stopPhase()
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
	// One approved address per snapshot; a failed connection cannot
	// fan out UDP probes across the DNS answer set.
	peer := netip.AddrPortFrom(ips[0], t.port)
	network := "udp4"
	if peer.Addr().Is6() {
		network = "udp6"
	}
	udp, err := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(peer))
	if err != nil {
		return nil, err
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
	if dialErr != nil {
		_ = p.Close()
		_ = tr.Close()
		setupDone()
		if h.selection.Mode == connectivity.HTTPUpstreamPreferH3 && phase.Err() == nil && h3FallbackEligible(req, dialErr, p.received.Load()) {
			release()
			owned = false
			h.observe("fallback")
			resp, err = t.inner.RoundTrip(req.WithContext(phase))
			if err != nil {
				return nil, err
			}
			streaming = true
			resp.Body = &http3UpstreamBody{ReadCloser: resp.Body, cleanup: func() { stopLife(); stopPhase() }}
			return resp, nil
		}
		return nil, dialErr
	}
	setupDone()
	state := conn.ConnectionState()
	actual, ok := conn.RemoteAddr().(*net.UDPAddr)
	if !ok || actual.AddrPort() != peer || !state.TLS.HandshakeComplete || state.TLS.Version != tls.VersionTLS13 ||
		state.TLS.NegotiatedProtocol != "h3" || state.TLS.DidResume || len(state.TLS.VerifiedChains) == 0 ||
		state.Used0RTT || state.SupportsDatagrams.Local || state.SupportsStreamResetPartialDelivery.Local {
		_ = conn.CloseWithError(0x101, "")
		_ = p.Close()
		_ = tr.Close()
		return nil, ErrTLS
	}
	// Keep the request context valid for streamed response bodies. Only
	// waiting for response headers is timed separately.
	call, stopCall := context.WithCancel(phase)
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			stopCall()
			stopLife()
			stopPhase()
			_ = conn.CloseWithError(0x100, "")
			_ = p.Close()
			_ = tr.Close()
			release()
		})
	}
	owned = false
	context.AfterFunc(call, cleanup)
	context.AfterFunc(conn.Context(), cleanup)
	timer := time.AfterFunc(t.inner.ResponseHeaderTimeout, stopCall)
	client := (&http3.Transport{DisableCompression: true, MaxResponseHeaderBytes: 64 << 10, EnableDatagrams: false}).NewClientConn(conn)
	resp, err = client.RoundTrip(req.WithContext(call))
	if !timer.Stop() && err == nil {
		err = context.DeadlineExceeded
	}
	if err != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		cleanup()
		return nil, err
	}
	if resp == nil || resp.ProtoMajor != 3 || resp.Body == nil {
		cleanup()
		return nil, ErrHTTP3Unavailable
	}
	streaming = true
	h.observe("response")
	resp.Body = &http3UpstreamBody{ReadCloser: resp.Body, cleanup: cleanup}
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
