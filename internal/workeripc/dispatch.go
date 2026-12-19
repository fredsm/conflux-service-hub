package workeripc

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	MaxChunk              = 64 << 10
	MaxStreamBytes  int64 = 64 << 20
	DispatchTimeout       = 300 * time.Second
)

type DispatchRequest struct {
	Version    int        `json:"version"`
	Assignment Assignment `json:"assignment"`
	Method     string     `json:"method"`
	Path       string     `json:"path"`
	Prefix     string     `json:"prefix"`
	Action     string     `json:"action"`
	Range      bool       `json:"range"`
}

func (q DispatchRequest) Valid() bool {
	if q.Version != Version || !validID(q.Assignment.FluxID) || !validRevision(q.Assignment.Revision) || len(q.Path) > 2048 || len(q.Prefix) > 2048 || !strings.HasPrefix(q.Path, "/") || !strings.HasPrefix(q.Prefix, "/") {
		return false
	}
	if q.Prefix != "/" && q.Path != q.Prefix && !strings.HasPrefix(q.Path, q.Prefix+"/") {
		return false
	}
	switch q.Method {
	case "GET", "HEAD", "OPTIONS":
		return q.Action == "read" || q.Action == "invoke"
	case "POST", "PUT", "PATCH", "DELETE":
		return q.Action == "write" || q.Action == "invoke"
	}
	return false
}

type DispatchResponse struct {
	Version    int         `json:"version"`
	Assignment Assignment  `json:"assignment"`
	Status     int         `json:"status"`
	Header     http.Header `json:"header"`
}

func (r DispatchResponse) Valid(a Assignment) bool {
	if r.Version != Version || r.Assignment != a || r.Status < 200 || r.Status > 599 || len(r.Header) > 8 {
		return false
	}
	for name, values := range r.Header {
		switch name {
		case "Content-Type", "Content-Length", "Cache-Control", "X-Content-Type-Options":
		default:
			return false
		}
		if len(values) != 1 || len(values[0]) > 1024 || strings.ContainsAny(values[0], "\r\n\x00") {
			return false
		}
	}
	return true
}

// One bounded chunk stream has an explicit zero-length terminator; raw EOF
// before that marker is truncation, never a successfully completed response.
type ChunkWriter struct {
	w         io.Writer
	remaining int64
	done      bool
}

func NewChunkWriter(w io.Writer, limit int64) *ChunkWriter {
	if limit < 0 || limit > MaxStreamBytes {
		limit = 0
	}
	return &ChunkWriter{w: w, remaining: limit}
}
func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, e := w.Write(p)
		if e != nil {
			return e
		}
		if n <= 0 || n > len(p) {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}
func (w *ChunkWriter) Write(p []byte) (int, error) {
	if w.done || int64(len(p)) > w.remaining {
		return 0, ErrProtocol
	}
	total := 0
	for len(p) > 0 {
		n := min(len(p), MaxChunk)
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], uint32(n))
		if e := writeAll(w.w, h[:]); e != nil {
			return total, e
		}
		if e := writeAll(w.w, p[:n]); e != nil {
			return total, e
		}
		total += n
		w.remaining -= int64(n)
		p = p[n:]
	}
	return total, nil
}
func (w *ChunkWriter) Finish() error {
	if w.done {
		return ErrProtocol
	}
	w.done = true
	return writeAll(w.w, []byte{0, 0, 0, 0})
}

type ChunkReader struct {
	r         io.Reader
	remaining int64
	chunk     uint32
	done      bool
}

func NewChunkReader(r io.Reader, limit int64) *ChunkReader {
	if limit < 0 || limit > MaxStreamBytes {
		limit = 0
	}
	return &ChunkReader{r: r, remaining: limit}
}
func (r *ChunkReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.done {
		return 0, io.EOF
	}
	if r.chunk == 0 {
		var h [4]byte
		if _, e := io.ReadFull(r.r, h[:]); e != nil {
			return 0, io.ErrUnexpectedEOF
		}
		n := binary.BigEndian.Uint32(h[:])
		if n == 0 {
			r.done = true
			return 0, io.EOF
		}
		if n > MaxChunk || int64(n) > r.remaining {
			return 0, ErrProtocol
		}
		r.chunk = n
	}
	n, e := io.ReadFull(r.r, p[:min(len(p), int(r.chunk))])
	r.chunk -= uint32(n)
	r.remaining -= int64(n)
	if e != nil {
		return n, io.ErrUnexpectedEOF
	}
	return n, nil
}

type DispatchHandler func(context.Context, DispatchRequest, net.Conn) error

func WriteDispatchResponse(w io.Writer, r DispatchResponse) error {
	if !r.Valid(r.Assignment) {
		return ErrProtocol
	}
	return writeFrame(w, r)
}

// Exchange admits one request per authenticated connection. At this checkpoint
// executable Fluxes are bodyless; a zero-byte request stream is mandatory.
func Exchange(ctx context.Context, path string, worker Peer, q DispatchRequest, w http.ResponseWriter, limit int64) (bool, error) {
	return exchange(ctx, path, worker, q, w, limit, nil)
}

// DispatchGuard is a Core-owned live authorization check. It is never encoded
// in a frame. Guarded exchanges fail closed before committing any response,
// and recheck before each bounded body write.
type DispatchGuard func(context.Context) error

func ExchangeGuarded(ctx context.Context, path string, worker Peer, q DispatchRequest, w http.ResponseWriter, limit int64, guard DispatchGuard) (bool, error) {
	if guard == nil {
		return false, ErrDenied
	}
	return exchange(ctx, path, worker, q, w, limit, guard)
}

func checkDispatch(ctx context.Context, guard DispatchGuard) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if guard != nil && guard(ctx) != nil {
		return ErrDenied
	}
	return ctx.Err()
}

type guardedBodyWriter struct {
	ctx   context.Context
	guard DispatchGuard
	w     io.Writer
}

func (w guardedBodyWriter) Write(p []byte) (int, error) {
	if e := checkDispatch(w.ctx, w.guard); e != nil {
		return 0, e
	}
	return w.w.Write(p)
}

func exchange(ctx context.Context, path string, worker Peer, q DispatchRequest, w http.ResponseWriter, limit int64, guard DispatchGuard) (committed bool, err error) {
	if !q.Valid() || limit < 1 || limit > MaxStreamBytes {
		return false, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, DispatchTimeout)
	defer cancel()
	if e := checkDispatch(ctx, guard); e != nil {
		return false, e
	}
	conn, e := dialPeer(ctx, path, worker)
	if e != nil {
		return false, e
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	if conn.SetDeadline(end) != nil {
		return false, ErrUnavailable
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if e = writeFrame(conn, q); e != nil {
		return false, e
	}
	if e = NewChunkWriter(conn, 0).Finish(); e != nil {
		return false, e
	}
	var r DispatchResponse
	if e = readFrame(conn, &r); e != nil || !r.Valid(q.Assignment) {
		return false, ErrProtocol
	}
	// Validate declared length before committing to the actual gateway writer.
	declared := -int64(1)
	if v := r.Header.Get("Content-Length"); v != "" {
		var e error
		declared, e = parseLength(v)
		if e != nil || declared > limit {
			return false, ErrProtocol
		}
	}
	if e := checkDispatch(ctx, guard); e != nil {
		return false, e
	}
	for k, v := range r.Header {
		w.Header()[k] = append([]string(nil), v...)
	}
	// Worker responses are never authoritative cache objects. Override any
	// child directive when the live Core guard is used.
	if guard != nil {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(r.Status)
	committed = true
	bodyLimit := limit
	if q.Method == "HEAD" || r.Status == 204 || r.Status == 304 {
		bodyLimit = 0
	} else if declared >= 0 {
		bodyLimit = declared
	}
	n, e := io.CopyBuffer(guardedBodyWriter{ctx, guard, w}, NewChunkReader(conn, bodyLimit), make([]byte, 32<<10))
	if e != nil {
		return true, e
	}
	if q.Method != "HEAD" && r.Status != 204 && r.Status != 304 && declared >= 0 && n != declared {
		return true, io.ErrUnexpectedEOF
	}
	return true, checkDispatch(ctx, guard)
}
func parseLength(v string) (int64, error) {
	if v == "" || len(v) > 10 {
		return 0, ErrProtocol
	}
	var n int64
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0, ErrProtocol
		}
		n = n*10 + int64(c-'0')
	}
	return n, nil
}
func handleDispatch(ctx context.Context, conn net.Conn, handler DispatchHandler) {
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, DispatchTimeout)
	defer cancel()
	end, _ := ctx.Deadline()
	if conn.SetDeadline(end) != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var q DispatchRequest
	if readFrame(conn, &q) != nil || !q.Valid() {
		return
	}
	var probe [1]byte
	if n, e := NewChunkReader(conn, 0).Read(probe[:]); n != 0 || e != io.EOF {
		return
	}
	_ = handler(ctx, q, conn)
}
