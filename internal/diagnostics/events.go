// Package diagnostics provides bounded, redacted lifecycle and trace history.
package diagnostics

import (
	"regexp"
 "errors"
	"sync"
	"sync/atomic"
	"time"
)

type Event struct {
	Sequence  uint64    `json:"sequence"`
	Time      time.Time `json:"time"`
	Component string    `json:"component"`
	FluxID    string    `json:"fluxId,omitempty"`
	Action    string    `json:"action"`
	Success   bool      `json:"success"`
}

// ring allocates only up to its fixed capacity and overwrites in O(1).
// Callers hold the journal lock.
type ring[T any] struct {
	rows         []T
	limit, start int
	next         uint64
}

func (r *ring[T]) append(v T) {
	if r.rows == nil {
		r.rows = make([]T, 0, r.limit)
	}
	if len(r.rows) < r.limit {
		r.rows = append(r.rows, v)
		return
	}
	r.rows[r.start] = v
	r.start = (r.start + 1) % r.limit
}
func (r *ring[T]) at(i int) T { return r.rows[(r.start+i)%len(r.rows)] }

type Journal struct {
	mu                            sync.Mutex
	events                        ring[Event]
	traces                        ring[TraceEvent]
	traceEnabled, pipelineEnabled atomic.Bool
 traceLimit int
}

func New(limit int) *Journal {
	return &Journal{events: ring[Event]{limit: min(max(limit, 1), 10000)}}
}

var safeID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

func cleanID(id string) string {
	if safeID.MatchString(id) {
		return id
	}
	return ""
}
func validAction(component, action string) bool {
	switch component {
	case "core":
		return action == "apply" || action == "ready" || action == "stopped" || action == "transfer.cleanup" || action == "trace.config" || action == "maintenance.checkpoint"
	case "orchestrator":
		switch action {
		case "validate", "apply", "restore", "close", "blueprint.apply", "blueprint.reconcile", "blueprint.recover", "cache.purge", "worker.start", "worker.dispatch", "embedded.retry":
			return true
		}
	case "dataplane":
		return action == "close" || action == "reconcile" || action == "owner.exit"
	}
	return false
}

// Record takes only predeclared lifecycle labels. Invalid identifiers are
// omitted; failed validation inputs must never enter the journal.
func (j *Journal) Record(component, id, action string, success bool) {
	if j == nil || !validAction(component, action) {
		return
	}
	id = cleanID(id)
	if action == "validate" {
		id = ""
	}
	j.mu.Lock()
	j.events.next++
	j.events.append(Event{j.events.next, time.Now().UTC(), component, id, action, success})
	j.mu.Unlock()
	// Dispatch failures can occur at request rate; retain them only in the bounded journal.
	if action != "worker.dispatch" {
		LogLifecycle(component, action, success)
	}
}

func (j *Journal) Snapshot() []Event {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]Event, 0, len(j.events.rows))
	for i := range j.events.rows {
		out = append(out, j.events.at(i))
	}
	return out
}

 // ConfigureRetention is a startup setting. Zero events preserves the existing
 // default; resizing preserves newest entries and sequence numbers.
 func (j *Journal) ConfigureRetention(events,traces int)error{
  if events<0||events>10000||traces<1||traces>10000{return errors.New("invalid diagnostic retention")}
  j.mu.Lock();defer j.mu.Unlock()
  if j.traceEnabled.Load(){return errors.New("configure retention before tracing")}
  if events>0&&j.events.limit!=events{
   prev:=j.events
   j.events=ring[Event]{limit:events,next:prev.next}
   for i:=max(0,len(prev.rows)-events);i<len(prev.rows);i++{j.events.append(prev.at(i))}
  }
  j.traceLimit=traces
  return nil
 }
