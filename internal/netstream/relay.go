// Package netstream implements bounded, protocol-opaque bidirectional streams.
package netstream

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/streambuf"
)

var ErrLimit = errors.New("network stream limit")
var ErrIdle = errors.New("network stream idle")

type Counts struct{ ToDestination, ToClient int64 }
type result struct {
	n         int64
	err       error
	direction int
}

// Relay owns both sockets until both halves finish. Any terminal error or
// cancellation closes both; clean EOF half-closes only the opposite writer.
// Bytes are charged across both directions before sending, never replayed.
func Relay(ctx context.Context, client, destination net.Conn, idle time.Duration, maxBytes int64) (Counts, error) {
	var counts Counts
	if client == nil || destination == nil || idle <= 0 || maxBytes <= 0 {
		return counts, ErrLimit
	}
	defer client.Close()
	defer destination.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		client.SetDeadline(time.Now())
		destination.SetDeadline(time.Now())
		client.Close()
		destination.Close()
	})
	defer stop()
	start := time.Now()
	var activity atomic.Int64
	var remaining atomic.Int64
	remaining.Store(maxBytes)
	done := make(chan result, 2)
	charge := func(n int64) bool {
		for {
			v := remaining.Load()
			if n > v {
				return false
			}
			if remaining.CompareAndSwap(v, v-n) {
				return true
			}
		}
	}
	copyHalf := func(dst, src net.Conn, dir int) {
		var total int64
		scratch := streambuf.Acquire()
		defer streambuf.Release(scratch)
		buf := scratch[:]
		for {
			if ctx.Err() != nil {
				done <- result{total, ctx.Err(), dir}
				return
			}
			n, e := src.Read(buf)
			if n > 0 {
				if !charge(int64(n)) {
					done <- result{total, ErrLimit, dir}
					return
				}
				for written := 0; written < n; {
					m, werr := dst.Write(buf[written:n])
					written += m
					total += int64(m)
					if m > 0 {
						n := time.Since(start).Nanoseconds()
						for old := activity.Load(); n > old; old = activity.Load() {
							if activity.CompareAndSwap(old, n) {
								break
							}
						}
					}
					if werr != nil {
						done <- result{total, werr, dir}
						return
					}
					if m == 0 {
						done <- result{total, io.ErrNoProgress, dir}
						return
					}
				}
			}
			if e != nil {
				if errors.Is(e, io.EOF) {
					if cw, ok := dst.(interface{ CloseWrite() error }); ok {
						e = cw.CloseWrite()
					} else {
						e = io.ErrClosedPipe
					}
				}
				done <- result{total, e, dir}
				return
			}
			if n == 0 {
				done <- result{total, io.ErrNoProgress, dir}
				return
			}
		}
	}
	go copyHalf(destination, client, 0)
	go copyHalf(client, destination, 1)
	// Wake only at the next possible idle deadline. Recent writes extend it
	// without scheduling a timer operation on every chunk.
	timer := time.NewTimer(idle)
	defer timer.Stop()
	idleC := timer.C
	var failure error
	active := 2
	ctxDone := ctx.Done()
	for active > 0 {
		select {
		case r := <-done:
			active--
			if r.direction == 0 {
				counts.ToDestination = r.n
			} else {
				counts.ToClient = r.n
			}
			if r.err != nil && failure == nil {
				failure = r.err
				cancel()
			}
		case <-idleC:
			if failure != nil {
				idleC = nil
				continue
			}
			remainingIdle := idle - (time.Since(start) - time.Duration(activity.Load()))
			if remainingIdle <= 0 {
				failure = ErrIdle
				idleC = nil
				cancel()
			} else {
				timer.Reset(remainingIdle)
			}
		case <-ctxDone:
			if failure == nil {
				failure = ctx.Err()
			}
			ctxDone = nil
		}
	}
	return counts, failure
}
