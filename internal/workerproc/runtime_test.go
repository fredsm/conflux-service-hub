package workerproc

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/workeripc"
)

func dedicated(id, fluxID string) workeripc.Plan {
	return workeripc.Plan{WorkerID: id, Mode: "dedicated-worker", Assignments: []workeripc.Assignment{{FluxID: fluxID, Revision: 3}}}
}
func shared() workeripc.Plan {
	return workeripc.Plan{WorkerID: "worker-shared", Mode: "shared-worker", GroupID: "api", GroupRevision: 2, Assignments: []workeripc.Assignment{{FluxID: "proxy", Revision: 3}, {FluxID: "relay", Revision: 4}}}
}
func snapshot(p workeripc.Plan) workeripc.Snapshot {
	s := workeripc.Snapshot{Plan: p.Clone()}
	if p.Mode == "shared-worker" {
		s.Limits = &workeripc.GroupLimits{MaxFluxes: 4, MemoryBytes: 128 << 20, CPUQuotaPercent: 200}
	}
	for _, a := range p.Assignments {
		raw := fmt.Sprintf(`{"apiVersion":"conflux/v1alpha1","id":%q,"type":"http-proxy","runtime":%q,"enabled":true,"workerGroup":%q,"workerGroupRevision":%d}`, a.FluxID, p.Mode, p.GroupID, p.GroupRevision)
		s.Fluxes = append(s.Fluxes, workeripc.FluxSnapshot{Assignment: a, Definition: json.RawMessage(raw), Pins: []workeripc.Pin{{Kind: "resource", ID: "origin", Revision: 1}}})
	}
	return s
}
func source(_ context.Context, p workeripc.Plan) (workeripc.Snapshot, error) { return snapshot(p), nil }
func TestRuntimeCatalog(t *testing.T) {
	for _, p := range []workeripc.Plan{shared(), dedicated("worker-a", "cdn")} {
		s := snapshot(p)
		r, e := NewRuntime(p, s)
		if e != nil {
			t.Fatal(e)
		}
		for _, a := range p.Assignments {
			f, ok := r.Assignment(a.FluxID, a.Revision)
			if !ok || f.Assignment != a {
				t.Fatal(f, ok)
			}
			if _, ok = r.Assignment(a.FluxID, a.Revision+1); ok {
				t.Fatal("stale assignment accepted")
			}
			clear(f.Definition)
			clear(f.Pins)
			if f, ok = r.Assignment(a.FluxID, a.Revision); !ok || !json.Valid(f.Definition) || f.Pins[0].ID != "origin" {
				t.Fatal("lookup mutated catalog")
			}
		}
		clear(s.Fluxes[0].Definition)
		if f, ok := r.Assignment(p.Assignments[0].FluxID, p.Assignments[0].Revision); !ok || !json.Valid(f.Definition) {
			t.Fatal("source mutated catalog")
		}
		if _, ok := r.Assignment("unassigned", 3); ok {
			t.Fatal("unassigned Flux")
		}
		r.Close()
		if _, ok := r.Assignment(p.Assignments[0].FluxID, p.Assignments[0].Revision); ok {
			t.Fatal("closed catalog")
		}
	}
}
func TestRuntimeRejectsUnsupportedPlacement(t *testing.T) {
	p := dedicated("worker-a", "files")
	s := snapshot(p)
	s.Fluxes[0].Definition = json.RawMessage(`{"apiVersion":"conflux/v1alpha1","id":"files","type":"sftp","runtime":"dedicated-worker","enabled":true}`)
	if _, e := NewRuntime(p, s); e == nil {
		t.Fatal("file service accepted")
	}
	s = snapshot(p)
	s.Fluxes[0].Assignment.Revision++
	if _, e := NewRuntime(p, s); e == nil {
		t.Fatal("stale snapshot accepted")
	}
}
