package httpflux

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/streambuf"
)

var (
	errRequestLimit     = errors.New("request byte limit exceeded")
	errRequestIdle      = errors.New("request idle timeout")
	errRequestBody      = errors.New("invalid request body")
	errUploadIncomplete = errors.New("upload did not complete")
	errResponseIdle     = errors.New("response idle timeout")
	errResponseLimit    = errors.New("response byte limit exceeded")
)

// uploadBody is a single-consumer reader owned by the HTTP request handler.
// The transport may close it concurrently with Read. It never closes the
// underlying server body (net/http owns it) or reads beyond the byte limit
// except for one overflow probe. No over-limit byte is sent upstream.
type uploadBody struct {
	reader             io.Reader
	rc                 *http.ResponseController
	ctx                context.Context
	cancel             context.CancelCauseFunc
	limit, expected, n int64
	idle               time.Duration
	mu, readMu         sync.Mutex
	done               chan struct{}
	terminal           bool
	err                error
	timer              *time.Timer
	epoch              uint64
	received           *atomic.Uint64
}

func newUpload(ctx context.Context, cancel context.CancelCauseFunc, rc *http.ResponseController, reader io.Reader, limit, expected int64, idle time.Duration, received *atomic.Uint64) *uploadBody {
	return &uploadBody{reader: reader, rc: rc, ctx: ctx, cancel: cancel, limit: limit, expected: expected, idle: idle, done: make(chan struct{}), received: received}
}
func nextDeadline(ctx context.Context, idle time.Duration) time.Time {
	d := time.Now().Add(idle)
	if end, ok := ctx.Deadline(); ok && end.Before(d) {
		d = end
	}
	return d
}
func (u *uploadBody) finishLocked(e error) {
	if u.terminal {
		return
	}
	u.terminal = true
	u.err = e
	u.epoch++
	if u.timer != nil {
		u.timer.Stop()
	}
	// An incomplete body cannot be reused safely; interrupt an outstanding
	// read before the handler gives up ownership of the connection.
	if e != nil {
		_ = u.rc.SetReadDeadline(time.Now())
	}
	close(u.done)
}
func (u *uploadBody) armLocked() {
	u.epoch++
	epoch := u.epoch
	if u.timer != nil {
		u.timer.Stop()
	}
	u.timer = time.AfterFunc(u.idle, func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		if !u.terminal && u.epoch == epoch {
			u.finishLocked(errRequestIdle)
			u.cancel(errRequestIdle)
		}
	})
}
func (u *uploadBody) Read(p []byte) (int, error) {
	u.readMu.Lock()
	defer u.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	u.mu.Lock()
	if u.terminal {
		e := u.err
		u.mu.Unlock()
		if e == nil {
			e = io.EOF
		}
		return 0, e
	}
	if e := u.ctx.Err(); e != nil {
		u.finishLocked(e)
		u.mu.Unlock()
		return 0, e
	}
	if u.timer == nil {
		u.armLocked()
	}
	if err := u.rc.SetReadDeadline(nextDeadline(u.ctx, u.idle)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		u.finishLocked(errRequestBody)
		u.mu.Unlock()
		return 0, errRequestBody
	}
	remaining := u.limit - u.n
	if u.expected >= 0 {
		remaining = min(remaining, u.expected-u.n)
	}
	// Read at most one extra byte to detect unknown-length overflow.
	if int64(len(p)) > remaining+1 {
		p = p[:int(remaining+1)]
	}
	u.mu.Unlock()
	n, e := u.reader.Read(p)
	if n > 0 {
		u.received.Add(uint64(n))
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.terminal {
		if u.err != nil {
			return 0, u.err
		}
		return 0, io.EOF
	}
	if int64(n) > remaining {
		failure := errRequestLimit
		if u.expected >= 0 && u.expected <= u.limit {
			failure = errRequestBody
		}
		u.n += remaining
		u.finishLocked(failure)
		return int(remaining), failure
	}
	u.n += int64(n)
	if e == io.EOF {
		if u.expected >= 0 && u.n != u.expected {
			u.finishLocked(errRequestBody)
			return n, errRequestBody
		}
		u.finishLocked(nil)
		return n, io.EOF
	}
	if e != nil {
		var ne net.Error
		if errors.As(e, &ne) && ne.Timeout() {
			u.finishLocked(errRequestIdle)
			return n, errRequestIdle
		}
		u.finishLocked(errRequestBody)
		return n, errRequestBody
	}
	if n > 0 {
		u.armLocked()
	}
	return n, nil
}
func (u *uploadBody) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.terminal {
		// A known-length body may have been consumed without a final EOF read.
		if u.expected >= 0 && u.n == u.expected {
			u.finishLocked(nil)
		} else {
			u.finishLocked(errUploadIncomplete)
		}
	}
	return nil
}
func (u *uploadBody) result() error { u.mu.Lock(); defer u.mu.Unlock(); return u.err }
func (u *uploadBody) await() error {
	u.mu.Lock()
	if !u.terminal && u.timer == nil {
		u.armLocked()
	}
	u.mu.Unlock()
	select {
	case <-u.done:
		return u.result()
	case <-u.ctx.Done():
		return context.Cause(u.ctx)
	}
}
func (u *uploadBody) release() {
	_ = u.Close()
	// The transport can close its request body asynchronously. Fence all
	// reads before returning the service handler or freeing its lease.
	u.readMu.Lock()
	u.readMu.Unlock()
}

// responseReadWatch bounds each upstream read by canceling the outbound
// context only while a read is active. Reuse one timer per sequential body;
// a callback which won the Stop race is joined before returning. After such
// a timeout the context is canceled, so the timer is never rearmed.
type responseReadWatch struct {
	timer *time.Timer
	fired chan struct{}
}

func (w *responseReadWatch) read(ctx context.Context, cancel context.CancelCauseFunc, r io.Reader, p []byte, idle time.Duration) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if w.timer == nil {
		w.fired = make(chan struct{})
		w.timer = time.AfterFunc(idle, func() { cancel(errResponseIdle); close(w.fired) })
	} else {
		w.timer.Reset(idle)
	}
	n, e := r.Read(p)
	if !w.timer.Stop() {
		<-w.fired
	}
	if err := ctx.Err(); err != nil {
		return n, err
	}
	return n, e
}

func copyResponse(ctx context.Context, cancel context.CancelCauseFunc, rc *http.ResponseController, w http.ResponseWriter, r io.Reader, limit, expected int64, idle time.Duration, flush bool, sentBytes *atomic.Uint64) error {
	scratch := streambuf.Acquire()
	defer streambuf.Release(scratch)
	buf := scratch[:]
	var watch responseReadWatch
	var sent int64
	empty := 0
	for {
		// No stale write deadline can expire while waiting for the next upstream chunk.
		if err := rc.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		remaining := limit - sent
		if expected >= 0 {
			remaining = min(remaining, expected-sent)
		}
		n, e := watch.read(ctx, cancel, r, buf[:int(min(int64(len(buf)), remaining+1))], idle)
		if int64(n) > remaining {
			return errResponseLimit
		}
		if n == 0 && e == nil {
			empty++
			if empty >= 100 {
				return io.ErrNoProgress
			}
		} else {
			empty = 0
		}
		if n > 0 {
			if err := rc.SetWriteDeadline(nextDeadline(ctx, idle)); err != nil && !errors.Is(err, http.ErrNotSupported) {
				return err
			}
			written, err := w.Write(buf[:n])
			sent += int64(written)
			if written > 0 {
				sentBytes.Add(uint64(written))
			}
			if err != nil {
				return err
			}
			if written != n {
				return io.ErrShortWrite
			}
			if flush {
				if err = rc.Flush(); err != nil {
					return err
				}
			}
		}
		if e == io.EOF {
			if expected >= 0 && sent != expected {
				return io.ErrUnexpectedEOF
			}
			if err := rc.SetWriteDeadline(nextDeadline(ctx, idle)); err != nil && !errors.Is(err, http.ErrNotSupported) {
				return err
			}
			return nil
		}
		if e != nil {
			return e
		}
	}
}
