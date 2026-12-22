package remoteagent

import (
	"github.com/fredsm/conflux-service-hub/internal/topology"
	"testing"
	"time"
)

func TestLeasedStaticSupervisor(t *testing.T) {
	now := time.Now()
	h := Heartbeat{Protocol: Protocol, NodeID: "node-a", CoreIdentity: "00000000000000000000000000000001", Version: "test", OS: "linux", Arch: "amd64", Features: []string{"heartbeat-v1", StaticFeature}, Capabilities: []topology.Capability{StaticCapability()}}
	task := Task{ID: "op-a", AssignmentID: "assignment-a", AssignmentRevision: 1, Method: "HEAD"}
	g := StaticGrant{ID: task.AssignmentID, Revision: 1, FluxID: "static-demo", FluxRevision: 1, Format: "text", Body: "hello", Methods: []string{"GET", "HEAD"}}
	ack := Ack{Protocol: Protocol, CoreIdentity: h.CoreIdentity, NodeID: h.NodeID, NodeRevision: 1, IntervalSeconds: int(Interval / time.Second), LeaseSeconds: LeaseSeconds, Assignments: []StaticGrant{g}, Task: &task}
	if h.Validate() != nil || ack.Validate(h) != nil {
		t.Fatal("valid protocol rejected")
	}
	var s Supervisor
	result, e := s.Apply(h, ack, now, now.Add(time.Second))
	if e != nil || result == nil || result.Body != "" || !result.Matches(g, task) {
		t.Fatal(result, e)
	}
	task.Method = "GET"
	result, e = s.Execute(task, now.Add(2*time.Second))
	if e != nil || result.Body != "hello" {
		t.Fatal(result, e)
	}
	if _, e = s.Execute(task, now.Add(LeaseSeconds*time.Second)); e == nil {
		t.Fatal("expired work accepted")
	}
	if _, e = s.Apply(h, ack, now, now.Add(LeaseSeconds*time.Second)); e == nil {
		t.Fatal("stale lease accepted")
	}
	ack.Task = nil
	ack.Assignments = nil
	if _, e = s.Apply(h, ack, now, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Execute(task, now); e == nil {
		t.Fatal("removed grant accepted")
	}
	h.Features = []string{"heartbeat-v1"}
	h.Capabilities = nil
	if h.Validate() != nil || ack.Validate(h) == nil {
		t.Fatal("old protocol negotiation")
	}
}
