package processing

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"unicode/utf8"
)

const DefaultMemoryBudget = 64 << 20
const MaxMemoryBudget = 256 << 20

// Engine enforces a process-wide budget for concurrent execution. It is not
// a general-purpose allocator. Input and returned output belong to the caller;
// the reservation covers the engine's working copy and potential output.
// Later allocating operations must account for their own working memory.
type Engine struct {
	mu       sync.Mutex
	budget   int
	reserved int
}

func NewEngine(budget int) (*Engine, error) {
	if budget < 1 || budget > MaxMemoryBudget {
		return nil, ErrDefinition
	}
	return &Engine{budget: budget}, nil
}
func (e *Engine) reserve(n int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if n > e.budget-e.reserved {
		return false
	}
	e.reserved += n
	return true
}
func (e *Engine) release(n int) {
	e.mu.Lock()
	e.reserved -= n
	e.mu.Unlock()
}
func (e *Engine) ReservedBytes() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reserved
}
func checkContext(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrTimeout
	}
	if ctx.Err() != nil {
		return ErrCanceled
	}
	return nil
}

// Execute runs a compiled plan against a caller-owned, bounded byte slice.
// It never mutates input. All steps here are fixed, non-expanding operations;
// no network, Vault, interpreter, callbacks or goroutines are available.
func (e *Engine) Execute(ctx context.Context, p *Plan, direction Direction, input []byte) ([]byte, error) {
	if p == nil || !p.Allows(direction) {
		return nil, ErrDefinition
	}
	ctx, cancel := context.WithTimeout(ctx, p.Duration())
	defer cancel()
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	l := p.limits
	if len(input) > l.InputBytes || len(input) > l.IntermediateBytes || len(input) > l.OutputBytes {
		return nil, ErrLimit
	}
	// Reserve worst-case working/output buffers before copying anything.
	reservation := l.IntermediateBytes + l.OutputBytes
	if !e.reserve(reservation) {
		return nil, ErrBusy
	}
	defer e.release(reservation)
	if p.format == Text && !utf8.Valid(input) || p.format == JSON && (!utf8.Valid(input) || !json.Valid(input)) {
		return nil, ErrRejected
	}
	data := append([]byte(nil), input...)
	success := false
	defer func() {
		if !success {
			clear(data)
		}
	}()
	for _, step := range p.steps {
		if err := checkContext(ctx); err != nil {
			return nil, err
		}
		switch step.Operation {
		case "identity":
		case "require-nonempty":
			if len(data) == 0 {
				return nil, ErrRejected
			}
		case "limit-bytes":
			if len(data) > step.LimitBytes {
				return nil, ErrLimit
			}
		default:
			return nil, ErrDefinition
		}
		if len(data) > l.IntermediateBytes {
			return nil, ErrLimit
		}
	}
	if len(data) > l.OutputBytes {
		return nil, ErrLimit
	}
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	success = true
	return data, nil
}
