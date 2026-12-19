// Package workerproc owns the staged worker catalog and local process lifecycle.
// A ready catalog alone is not an execution grant; the separately scoped dispatch adapter admits only supported exact assignments.
package workerproc

import (
	"encoding/json"
	"slices"
	"sync"

	"github.com/fredsm/conflux-service-hub/internal/workeripc"
)

// Runtime is an immutable, process-local, exact-revision catalog. It carries
// no database, Vault, network client, storage handle or execution adapter.
type Runtime struct {
	mu      sync.RWMutex
	plan    workeripc.Plan
	entries map[string]workeripc.FluxSnapshot
}

func NewRuntime(p workeripc.Plan, s workeripc.Snapshot) (*Runtime, error) {
	if e := s.Validate(p); e != nil {
		return nil, e
	}
	r := &Runtime{plan: p.Clone(), entries: map[string]workeripc.FluxSnapshot{}}
	for _, f := range s.Fluxes {
		var d struct {
			Type       string `json:"type"`
			APIVersion string `json:"apiVersion"`
		}
		if json.Unmarshal(f.Definition, &d) != nil || d.APIVersion != "conflux/v1alpha1" {
			r.Close()
			return nil, workeripc.ErrProtocol
		}
		switch d.Type {
		case "http-proxy", "api-relay", "direct-handler", "transform", "cdn":
		default:
			r.Close()
			return nil, workeripc.ErrDenied
		}
		r.entries[f.Assignment.FluxID] = cloneFlux(f)
	}
	return r, nil
}
func cloneFlux(f workeripc.FluxSnapshot) workeripc.FluxSnapshot {
	f.Definition = slices.Clone(f.Definition)
	f.Pins = slices.Clone(f.Pins)
	return f
}
func (r *Runtime) Assignment(id string, revision uint64) (workeripc.FluxSnapshot, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	f, ok := r.entries[id]
	if !ok || f.Assignment.Revision != revision {
		return workeripc.FluxSnapshot{}, false
	}
	return cloneFlux(f), true
}
func (r *Runtime) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.entries {
		clear(f.Definition)
		clear(f.Pins)
	}
	clear(r.entries)
	r.plan = workeripc.Plan{}
}
