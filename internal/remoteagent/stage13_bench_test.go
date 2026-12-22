package remoteagent

import (
	"github.com/fredsm/conflux-service-hub/internal/topology"
	"testing"
	"time"
)

func BenchmarkStage13RemoteStaticExecution(b *testing.B) {
	now := time.Now()
	h := Heartbeat{Protocol: Protocol, NodeID: "node-a", CoreIdentity: "00000000000000000000000000000001", Version: "test", OS: "linux", Arch: "amd64", Features: []string{"heartbeat-v1", StaticFeature}, Capabilities: []topology.Capability{StaticCapability()}}
	task := Task{ID: "op-a", AssignmentID: "assignment-a", AssignmentRevision: 1, Method: "GET"}
	grant := StaticGrant{ID: task.AssignmentID, Revision: 1, FluxID: "static-demo", FluxRevision: 1, Format: "text", Body: "hello", Methods: []string{"GET", "HEAD"}}
	ack := Ack{Protocol: Protocol, CoreIdentity: h.CoreIdentity, NodeID: h.NodeID, NodeRevision: 1, IntervalSeconds: int(Interval / time.Second), LeaseSeconds: LeaseSeconds, Assignments: []StaticGrant{grant}}
	var s Supervisor
	if _, e := s.Apply(h, ack, now, now); e != nil {
		b.Fatal(e)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, e := s.Execute(task, now.Add(time.Second))
		if e != nil || r == nil || r.Body != "hello" || !r.Matches(grant, task) {
			b.Fatal(r, e)
		}
	}
}
