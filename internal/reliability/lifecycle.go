// Package reliability provides bounded lifecycle and overload primitives.
package reliability

import (
	"context"
	"sync"
	"time"
)

// ShutdownBudget leaves five seconds before the native unit's 30-second kill deadline.
const ShutdownBudget = 25 * time.Second

func Lock(ctx context.Context, mu *sync.Mutex) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if mu.TryLock() {
		return nil
	}
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := ctx.Err(); err != nil {
				return err
			}
			if mu.TryLock() {
				return nil
			}
		}
	}
}
func Wait(ctx context.Context, done <-chan struct{}) error {
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	default:
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

const ManagementRequests = 32
const ServiceRequests = 128
const ManagementConnections = 128

type Snapshot struct {
	Limit    int    `json:"limit"`
	Active   int    `json:"active"`
	Peak     int    `json:"peak"`
	Rejected uint64 `json:"rejected"`
	Draining bool   `json:"draining"`
}

// Gate rejects excess work rather than queuing. A successful Enter must be
// paired with one Leave. Closing admission does not cancel admitted work.
type Gate struct {
	mu    sync.Mutex
	state Snapshot
	done  chan struct{}
}

func NewGate(limit int) *Gate {
	return &Gate{state: Snapshot{Limit: max(0, limit)}, done: make(chan struct{})}
}
func (g *Gate) Enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state.Draining || g.state.Active >= g.state.Limit {
		g.state.Rejected++
		return false
	}
	g.state.Active++
	g.state.Peak = max(g.state.Peak, g.state.Active)
	return true
}
func (g *Gate) Leave() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state.Active <= 0 {
		panic("unbalanced request admission")
	}
	g.state.Active--
	if g.state.Draining && g.state.Active == 0 {
		close(g.done)
	}
}
func (g *Gate) CloseAdmission() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state.Draining {
		return
	}
	g.state.Draining = true
	if g.state.Active == 0 {
		close(g.done)
	}
}
func (g *Gate) Wait(ctx context.Context) error { return Wait(ctx, g.done) }
func (g *Gate) Snapshot() Snapshot             { g.mu.Lock(); defer g.mu.Unlock(); return g.state }
