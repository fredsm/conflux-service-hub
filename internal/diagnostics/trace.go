package diagnostics

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"
)

const TraceCapacity = 2048

type TraceEvent struct {
	Sequence             uint64    `json:"sequence"`
	Time                 time.Time `json:"time"`
	RequestID            string    `json:"request_id"`
	FluxID               string    `json:"flux_id,omitempty"`
	Revision             uint64    `json:"revision,omitempty"`
	Stage                string    `json:"stage"`
	Outcome              string    `json:"outcome"`
	DurationMicroseconds int64     `json:"duration_microseconds"`
	Status               int       `json:"status,omitempty"`
	Step                 int       `json:"step,omitempty"`
	Direction            string    `json:"direction,omitempty"`
}
type traceKey struct{}
type traceScope struct {
	journal  *Journal
	id, flux string
	revision uint64
	pipeline bool
}

// ConfigureTracing is called before serving. The separate fixed-capacity
// trace ring can never evict lifecycle entries. No sink or goroutine runs.
func (j *Journal) ConfigureTracing(enabled, pipeline bool) error {
	if pipeline && !enabled {
		return errors.New("pipeline timing requires HTTP tracing")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.traceEnabled.Store(enabled)
	j.pipelineEnabled.Store(pipeline)
	if enabled {
		j.traces.limit = j.traceLimit
 if j.traces.limit==0{j.traces.limit=TraceCapacity}
	} else {
		j.traces = ring[TraceEvent]{}
	}
	return nil
}

// StartTrace generates a fresh server-owned identifier. No inbound header or
// data is read. Entropy failure disables this trace without denying service.
func (j *Journal) StartTrace(ctx context.Context) (context.Context, string) {
	if j == nil {
		return ctx, ""
	}
	enabled, pipeline := j.traceEnabled.Load(), j.pipelineEnabled.Load()
	if !enabled {
		return ctx, ""
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ctx, ""
	}
	id := hex.EncodeToString(raw[:])
	return context.WithValue(ctx, traceKey{}, traceScope{journal: j, id: id, pipeline: pipeline}), id
}

func BindFlux(ctx context.Context, id string, revision uint64) context.Context {
	s, ok := ctx.Value(traceKey{}).(traceScope)
	if !ok {
		return ctx
	}
	s.flux = cleanID(id)
	if s.flux != "" {
		s.revision = revision
	}
	return context.WithValue(ctx, traceKey{}, s)
}
func PipelineTiming(ctx context.Context) bool {
	s, ok := ctx.Value(traceKey{}).(traceScope)
	return ok && s.pipeline
}
func Trace(ctx context.Context, stage, outcome string, elapsed time.Duration, status, step int) {
	recordTrace(ctx, stage, outcome, elapsed, status, step, "")
}
func PipelineStep(ctx context.Context, direction, outcome string, elapsed time.Duration, step int) {
	if direction != "request" && direction != "response" && direction != "direct" {
		return
	}
	recordTrace(ctx, "pipeline", outcome, elapsed, 0, step, direction)
}
func recordTrace(ctx context.Context, stage, outcome string, elapsed time.Duration, status, step int, direction string) {
	s, ok := ctx.Value(traceKey{}).(traceScope)
	if !ok {
		return
	}
	switch stage {
	case "listener", "dispatch", "http":
		if step != 0 {
			return
		}
	case "pipeline":
		if !s.pipeline || step < 1 || step > 32 || direction == "" {
			return
		}
	default:
		return
	}
	switch outcome {
	case "completed", "rejected", "aborted", "dispatched", "unavailable", "skipped", "failed":
	default:
		return
	}
	if status < 100 || status > 599 {
		status = 0
	}
	j := s.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.traceEnabled.Load() {
		return
	}
	j.traces.next++
	j.traces.append(TraceEvent{Sequence: j.traces.next, Time: time.Now().UTC(), RequestID: s.id, FluxID: s.flux, Revision: s.revision, Stage: stage, Outcome: outcome, DurationMicroseconds: max(elapsed.Microseconds(), 0), Status: status, Step: step, Direction: direction})
}

// TraceOptions accepts only exact boolean deployment settings.
func TraceOptions(http, pipeline string) (bool, bool, error) {
	for _, v := range []string{http, pipeline} {
		if v != "" && v != "true" && v != "false" {
			return false, false, errors.New("invalid trace settings")
		}
	}
	if pipeline == "true" && http != "true" {
		return false, false, errors.New("pipeline timing requires HTTP tracing")
	}
	return http == "true", pipeline == "true", nil
}
