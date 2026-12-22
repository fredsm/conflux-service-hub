package reliability

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestStage13GateSaturationDrain(t *testing.T) {
	g := NewGate(8)
	var wg sync.WaitGroup
	admitted := make(chan bool, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); admitted <- g.Enter() }()
	}
	wg.Wait()
	close(admitted)
	n := 0
	for ok := range admitted {
		if ok {
			n++
		}
	}
	if n != 8 || g.Snapshot().Rejected != 56 {
		t.Fatal(g.Snapshot())
	}
	g.CloseAdmission()
	g.CloseAdmission()
	if g.Enter() {
		t.Fatal("admitted during drain")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := g.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		g.Leave()
	}
	if err := g.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := g.Snapshot(); s.Active != 0 || s.Peak != 8 || !s.Draining || s.Rejected != 57 {
		t.Fatal(s)
	}
}
func TestStage13ContextLock(t *testing.T) {
	var mu sync.Mutex
	mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := Lock(ctx, &mu); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	mu.Unlock()
	if err := Lock(context.Background(), &mu); err != nil {
		t.Fatal(err)
	}
	mu.Unlock()
}
