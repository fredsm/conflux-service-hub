package transport

import (
	"context"
	"io"
	"sync"
	"time"
)

const http3StreamIdle = 30 * time.Second

// Independent per-stream progress deadline: other multiplexed streams cannot
// keep a stalled upload or download alive. One timer per admitted stream.
type http3StreamWatch struct {
	mu       sync.Mutex
	last     time.Time
	interval time.Duration
	timer    *time.Timer
	cancel   context.CancelFunc
	stopped  bool
}

func newHTTP3StreamWatch(interval time.Duration, cancel context.CancelFunc) *http3StreamWatch {
	w := &http3StreamWatch{last: time.Now(), interval: interval, cancel: cancel}
	w.mu.Lock()
	w.timer = time.AfterFunc(interval, w.expire)
	w.mu.Unlock()
	return w
}
func (w *http3StreamWatch) expire() {
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return
	}
	left := w.interval - time.Since(w.last)
	if left > 0 {
		w.timer.Reset(left)
		w.mu.Unlock()
		return
	}
	w.stopped = true
	w.mu.Unlock()
	w.cancel()
}
func (w *http3StreamWatch) progress() {
	w.mu.Lock()
	if !w.stopped {
		w.last = time.Now()
	}
	w.mu.Unlock()
}
func (w *http3StreamWatch) stop() {
	w.mu.Lock()
	w.stopped = true
	w.timer.Stop()
	w.mu.Unlock()
}

type http3ProgressBody struct {
	io.ReadCloser
	watch *http3StreamWatch
}

func (b *http3ProgressBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.watch.progress()
	}
	return n, err
}
