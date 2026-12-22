package httpflux

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

type stage13WatchDeadlineReader struct{ ctx context.Context }

func (r stage13WatchDeadlineReader) Read([]byte) (int, error) { <-r.ctx.Done(); return 0, r.ctx.Err() }

func TestResponseReadWatchReuseAndTimeout(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	var watch responseReadWatch
	p := make([]byte, 1)
	r := strings.NewReader("abc")
	for _, want := range []byte("abc") {
		n, e := watch.read(ctx, cancel, r, p, time.Second)
		if n != 1 || e != nil || p[0] != want {
			t.Fatal(n, e, p)
		}
	}
	if n, e := watch.read(ctx, cancel, r, p, time.Second); n != 0 || !errors.Is(e, io.EOF) {
		t.Fatal(n, e)
	}
	// A stopped timer must not fire while downstream is between reads.
	n, e := watch.read(ctx, cancel, strings.NewReader("x"), p, 50*time.Millisecond)
	if n != 1 || e != nil {
		t.Fatal(n, e)
	}
	time.Sleep(100 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("stale timer", ctx.Err())
	}
	if _, e := watch.read(ctx, cancel, stage13WatchDeadlineReader{ctx}, p, 20*time.Millisecond); !errors.Is(e, context.Canceled) || !errors.Is(context.Cause(ctx), errResponseIdle) {
		t.Fatal(e, context.Cause(ctx))
	}
	if _, e := watch.read(ctx, cancel, strings.NewReader("x"), p, time.Second); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
