package processing

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"sync"
	"time"
	"unicode/utf8"
)

const DefaultMemoryBudget = 64 << 20
const MaxMemoryBudget = 256 << 20

// Engine enforces a process-wide budget for concurrent execution. It is not
// a general-purpose allocator. Input and returned output belong to the caller;
// the reservation covers the engine's working copy and potential output.
// Later allocating operations must account for their own working memory.
type Engine struct {
	mu         sync.Mutex
	budget     int
	reserved   int
	ioReserved int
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
// It never mutates input. All steps are built-in and bounded;
// no network, interpreter or unrestricted Vault access is available.
// Execute rejects keyed plans; only ExecuteScoped accepts the operation-only
// capability supplied by the admitted runtime adapter.
func (e *Engine) Execute(ctx context.Context, p *Plan, direction Direction, input []byte) ([]byte, error) {
	return e.ExecuteScoped(ctx, p, direction, input, nil)
}

func (e *Engine) ExecuteScoped(ctx context.Context, p *Plan, direction Direction, input []byte, crypto CryptoExecutor) ([]byte, error) {
	if p == nil || !p.Allows(direction) {
		return nil, ErrDefinition
	}
	if len(p.CryptoUses()) != 0 && crypto == nil {
		return nil, ErrDefinition
	}
	ctx, cancel := context.WithTimeout(ctx, p.Duration())
	defer cancel()
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	l := p.limits
	if len(input) > l.InputBytes || len(input) > l.IntermediateBytes {
		return nil, ErrLimit
	}
	// Reserve worst-case working/output buffers before copying anything.
	reservation := l.IntermediateBytes + l.OutputBytes
	if p.advanced {
		reservation = 4*l.IntermediateBytes + l.OutputBytes
	}
	if p.structured {
		reservation += structuredScratch
	}
	if !e.reserve(reservation) {
		return nil, ErrBusy
	}
	defer e.release(reservation)
	if p.format == Text && !utf8.Valid(input) || p.format == JSON && (!utf8.Valid(input) || !json.Valid(input)) {
		return nil, ErrRejected
	}
	if p.structured && p.format == JSON {
		if _, err := parseJSON(ctx, input); err != nil {
			return nil, err
		}
	}
	data := append([]byte(nil), input...)
	success := false
	defer func() {
		if !success {
			clear(data)
		}
	}()
	timing := diagnostics.PipelineTiming(ctx)
	for i, step := range p.steps {
		var started time.Time
		if timing {
			started = time.Now()
		}
		traceStep := func(outcome string) {
			if timing {
				diagnostics.PipelineStep(ctx, string(direction), outcome, time.Since(started), i+1)
			}
		}
		if err := checkContext(ctx); err != nil {
			traceStep("failed")
			return nil, err
		}
		if step.When != nil {
			match, err := conditionMatches(ctx, data, step.When)
			if err != nil {
				traceStep("failed")
				return nil, err
			}
			if !match {
				traceStep("skipped")
				continue
			}
		}
		var next []byte
		var err error
		replace := false
		switch step.Operation {
		case "identity":
		case "require-nonempty":
			if len(data) == 0 {
				traceStep("failed")
				return nil, ErrRejected
			}
		case "limit-bytes":
			if len(data) > step.LimitBytes {
				traceStep("failed")
				return nil, ErrLimit
			}
		case "json-map":
			next, err = mapJSON(ctx, data, step.Mapping, l.IntermediateBytes)
			replace = true
		case "json-validate":
			err = validateJSON(ctx, data, step.Validation)
		case "convert":
			next, err = convertData(ctx, data, step.Conversion, l.IntermediateBytes)
			replace = true
		case "hash":
			next, err = hashData(data, step.Hash, l.IntermediateBytes)
			replace = true
		case "encrypt", "decrypt", "mac", "verify-mac", "sign", "verify-signature":
			next, err = crypto(ctx, step.ID, data, l.IntermediateBytes)
			replace = true
		default:
			traceStep("failed")
			return nil, ErrDefinition
		}
		if err != nil {
			traceStep("failed")
			clear(next)
			if err := checkContext(ctx); err != nil {
				return nil, err
			}
			return nil, err
		}
		if replace {
			clear(data)
			data = next
		}
		if len(data) > l.IntermediateBytes {
			traceStep("failed")
			return nil, ErrLimit
		}
		traceStep("completed")
	}
	if len(data) > l.OutputBytes {
		return nil, ErrLimit
	}
	if p.outputFormat == Text && !utf8.Valid(data) || p.outputFormat == JSON && !json.Valid(data) {
		return nil, ErrRejected
	}
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	success = true
	return data, nil
}

// ReserveIO bounds transport-owned buffers separately from execution scratch.
// Callers hold this reservation until the request's buffers are no longer used.
func (e *Engine) ReserveIO(n int) (func(), error) {
	if n < 0 {
		return nil, ErrLimit
	}
	e.mu.Lock()
	if n > e.budget-e.ioReserved {
		e.mu.Unlock()
		return nil, ErrBusy
	}
	e.ioReserved += n
	e.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { e.mu.Lock(); e.ioReserved -= n; e.mu.Unlock() }) }, nil
}
