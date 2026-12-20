package forwardflux

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/netstream"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"
)

const headerLimit = 32 << 10

func failure(conn net.Conn, status int) error {
	// No user-supplied authority, credential, path or error details in replies.
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", status, http.StatusText(status))
	return flux.ErrNetworkUnavailable
}

type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c idleConn) Read(b []byte) (int, error) {
	if e := c.SetReadDeadline(time.Now().Add(c.idle)); e != nil {
		return 0, e
	}
	return c.Conn.Read(b)
}
func (c idleConn) Write(b []byte) (int, error) {
	if e := c.SetWriteDeadline(time.Now().Add(c.idle)); e != nil {
		return 0, e
	}
	return c.Conn.Write(b)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }
func (c bufferedConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return io.ErrClosedPipe
}

func serve(ctx context.Context, client net.Conn, s flux.NetworkSettings, a runtime.ForwardAdmission) error {
	defer client.Close()
	idle := time.Duration(s.IdleSeconds) * time.Second
	// Read exactly one bounded HTTP/1.1 header block. The buffered reader is
	// retained for request bodies and any pipelined CONNECT tunnel bytes.
	if e := client.SetDeadline(time.Now().Add(min(5*time.Second, idle))); e != nil {
		return e
	}
	limited := &io.LimitedReader{R: client, N: headerLimit}
	br := bufio.NewReader(limited)
	req, e := http.ReadRequest(br)
	if e != nil {
		return failure(client, http.StatusBadRequest)
	}
	target, e := requestTarget(req)
	if e != nil {
		return failure(client, http.StatusBadRequest)
	}
	if req.Method == "CONNECT" && !s.AllowCONNECT {
		return failure(client, http.StatusForbidden)
	}
	if req.ContentLength > s.MaxBytesPerSession {
		return failure(client, http.StatusRequestEntityTooLarge)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if e = client.SetDeadline(time.Time{}); e != nil {
		return e
	}
	// Destination selection and authorization happen before connecting or
	// sending a successful CONNECT response.
	upstream, e := a.Dial(ctx, target, req.Method)
	if e != nil {
		return failure(client, http.StatusForbidden)
	}
	defer upstream.Close()
	peer, e := netip.ParseAddrPort(upstream.RemoteAddr().String())
	if e != nil {
		return failure(client, http.StatusBadGateway)
	}
	if e = a.Check(ctx, target, req.Method, peer); e != nil {
		return failure(client, http.StatusForbidden)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	checkCtx, cancel := context.WithCancel(ctx)
	checked := make(chan struct{})
	defer func() { cancel(); <-checked }()
	stop := context.AfterFunc(checkCtx, func() { client.Close(); upstream.Close() })
	defer stop()
	go func() {
		defer close(checked)
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-checkCtx.Done():
				return
			case <-tick.C:
				if a.Check(checkCtx, target, req.Method, peer) != nil {
					cancel()
					return
				}
			}
		}
	}()
	// Header read budget is no longer needed. Keep any bytes already buffered.
	limited.N = math.MaxInt64
	if e = client.SetDeadline(time.Time{}); e != nil {
		return e
	}
	if req.Method == "CONNECT" {
		if e = client.SetWriteDeadline(time.Now().Add(idle)); e != nil {
			return e
		}
		if _, e = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
			return e
		}
		if e = client.SetDeadline(time.Time{}); e != nil {
			return e
		}
		counts, e := netstream.Relay(checkCtx, bufferedConn{client, br}, upstream, idle, s.MaxBytesPerSession)
		if a.Report != nil {
			a.Report(counts.ToDestination, counts.ToClient)
		}
		return e
	}
	limited.R = idleConn{client, idle}
	return forwardHTTP(checkCtx, idleConn{client, idle}, idleConn{upstream, idle}, req, s, a)
}

var errBudget = errors.New("proxy byte limit")

type budget struct{ left, out, in atomic.Int64 }
type budgetBody struct {
	r   io.Reader
	b   *budget
	out bool
}

func (r budgetBody) Read(p []byte) (int, error) {
	remaining := r.b.left.Load()
	if remaining <= 0 {
		var one [1]byte
		n, e := r.r.Read(one[:])
		if n > 0 {
			return 0, errBudget
		}
		return 0, e
	}
	if int64(len(p)) > remaining {
		p = p[:int(remaining)]
	}
	n, e := r.r.Read(p)
	for old := r.b.left.Load(); ; old = r.b.left.Load() {
		if int64(n) > old {
			return 0, errBudget
		}
		if r.b.left.CompareAndSwap(old, old-int64(n)) {
			break
		}
	}
	if r.out {
		r.b.out.Add(int64(n))
	} else {
		r.b.in.Add(int64(n))
	}
	return n, e
}

// The enclosing session owns both sockets; do not drain an untrusted upload
// on Close (the standard ReadRequest body may otherwise drain to EOF).
func (budgetBody) Close() error { return nil }

func forwardHTTP(ctx context.Context, client, upstream net.Conn, req *http.Request, s flux.NetworkSettings, a runtime.ForwardAdmission) error {
	b := &budget{}
	b.left.Store(s.MaxBytesPerSession)
	defer func() {
		if a.Report != nil {
			a.Report(b.out.Load(), b.in.Load())
		}
	}()
	out := req.Clone(ctx)
	out.RequestURI = ""
	out.Close = true
	stripHop(out.Header)
	out.Header.Set("Via", "1.1 conflux")
	out.Host = out.URL.Host
	out.Trailer = nil
	if req.Body != nil && req.Body != http.NoBody {
		out.Body = budgetBody{r: req.Body, b: b, out: true}
	}
	// An already admitted connected socket is supplied exactly once. The HTTP
	// transport cannot change destination, reuse a connection or follow redirects.
	var used atomic.Bool
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: headerLimit,
		ResponseHeaderTimeout: time.Duration(s.IdleSeconds) * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || !used.CompareAndSwap(false, true) || ctx.Err() != nil {
				return nil, flux.ErrNetworkUnavailable
			}
			return upstream, nil
		},
	}
	defer tr.CloseIdleConnections()
	resp, e := tr.RoundTrip(out)
	if e != nil {
		return failure(client, http.StatusBadGateway)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols || resp.StatusCode == http.StatusProxyAuthRequired {
		return failure(client, http.StatusBadGateway)
	}
	if req.Method != "HEAD" && resp.ContentLength > b.left.Load() {
		return failure(client, http.StatusBadGateway)
	}
	stripHop(resp.Header)
	resp.Trailer = nil
	resp.Close = true
	resp.Header.Set("Via", "1.1 conflux")
	if resp.Body != nil && resp.Body != http.NoBody {
		resp.Body = budgetBody{r: resp.Body, b: b}
	}
	// Response.Write streams the body using standard HTTP framing. A budget,
	// I/O or revocation error after headers simply closes the connection;
	// never append a second response to a partially transmitted response.
	return resp.Write(client)
}
