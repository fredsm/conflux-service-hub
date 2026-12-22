package diagnostics

import "time"

type Filter struct {
	After                                         uint64
	Limit                                         int
	Component, Action, FluxID, RequestID, Outcome string
	Success                                       *bool
}
type Page[T any] struct {
	Entries        []T       `json:"entries"`
	OldestSequence uint64    `json:"oldest_sequence"`
	LatestSequence uint64    `json:"latest_sequence"`
	NextAfter      uint64    `json:"next_after"`
	HistoryLost    bool      `json:"history_lost"`
	More           bool      `json:"more"`
	Enabled        bool      `json:"enabled"`
	SampledAt      time.Time `json:"sampled_at"`
}

func page[T any](r *ring[T], f Filter, enabled bool, seq func(T) uint64, match func(T) bool) Page[T] {
	limit := min(max(f.Limit, 1), 1000)
	p := Page[T]{Entries: make([]T, 0, min(limit, len(r.rows))), Enabled: enabled, LatestSequence: r.next, NextAfter: f.After, SampledAt: time.Now().UTC()}
	if len(r.rows) == 0 {
		return p
	}
	p.OldestSequence = seq(r.at(0))
	p.HistoryLost = f.After != 0 && f.After < p.OldestSequence-1
	for i := range r.rows {
		v := r.at(i)
		n := seq(v)
		if n <= f.After {
			continue
		}
		if match(v) {
			if len(p.Entries) == limit {
				p.More = true
				break
			}
			p.Entries = append(p.Entries, v)
		}
		p.NextAfter = n
	}
	return p
}
func (j *Journal) FilterEvents(f Filter) Page[Event] {
	j.mu.Lock()
	defer j.mu.Unlock()
	return page(&j.events, f, true, func(v Event) uint64 { return v.Sequence }, func(v Event) bool {
		return (f.Component == "" || v.Component == f.Component) && (f.Action == "" || v.Action == f.Action) && (f.FluxID == "" || v.FluxID == f.FluxID) && (f.Success == nil || v.Success == *f.Success)
	})
}
func (j *Journal) FilterTraces(f Filter) Page[TraceEvent] {
	j.mu.Lock()
	defer j.mu.Unlock()
	return page(&j.traces, f, j.traceEnabled.Load(), func(v TraceEvent) uint64 { return v.Sequence }, func(v TraceEvent) bool {
		return (f.Action == "" || v.Stage == f.Action) && (f.FluxID == "" || v.FluxID == f.FluxID) && (f.RequestID == "" || v.RequestID == f.RequestID) && (f.Outcome == "" || v.Outcome == f.Outcome)
	})
}
