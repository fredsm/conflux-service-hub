package topology

import (
	"encoding/json"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

func TestPlacementNeverTrustsRemoteDeclarations(t *testing.T) {
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "demo", Name: "Demo", Type: flux.DirectHandlerType, Runtime: flux.Embedded, Enabled: true, Settings: json.RawMessage(`{}`)}
	c := Capability{Type: d.Type, Runtime: d.Runtime}
	nodes := []NodeView{
		{NodeRecord: NodeRecord{Definition: Node{ID: "remote-a", Name: "Remote", Kind: "remote", Enabled: true, Labels: map[string]string{"zone": "west"}, ExpectedCapabilities: []Capability{c}}, Revision: 1}, State: "local", Capabilities: []Capability{c}},
		{NodeRecord: NodeRecord{Definition: Node{ID: LocalID, Name: "Core", Kind: "local", Enabled: true, Labels: map[string]string{"zone": "east"}}, Revision: 1}, State: "local", Capabilities: []Capability{c}},
	}
	out, e := Evaluate(d, 1, nodes, Constraints{}, nil)
	if e != nil || out.SelectedNode != LocalID || out.Candidates[1].Eligible || !out.Candidates[1].MatchesCapability {
		t.Fatal(out, e)
	}
	out, e = Evaluate(d, 1, nodes, Constraints{RequiredLabels: map[string]string{"zone": "west"}}, nil)
	if e != nil || out.SelectedNode != "" {
		t.Fatal(out, e)
	}
	out, e = Evaluate(d, 1, nodes, Constraints{}, []string{"worker_contract_or_capacity_unavailable"})
	if e != nil || out.SelectedNode != "" {
		t.Fatal(out, e)
	}
	if _, e = Evaluate(d, 1, nodes, Constraints{AllowedNodes: []string{"unknown"}}, nil); e == nil {
		t.Fatal("unknown constraint accepted")
	}
	nodes[1].Definition.ExpectedCapabilities = []Capability{c}
	if nodes[1].Definition.Validate() == nil {
		t.Fatal("local capability declaration accepted")
	}
}
func TestGraphDeduplicationAndClosedEdges(t *testing.T) {
	g := NewGraph()
	a := g.Vertex("flux", "a", 1)
	b := g.Vertex("flux", "b", 1)
	g.Link(a, b, "depends-on")
	g.Link(a, b, "depends-on")
	out, e := g.Build()
	if e != nil || len(out.Vertices) != 2 || len(out.Edges) != 1 {
		t.Fatal(out, e)
	}
	g.Link(a, "missing", "depends-on")
	if _, e = g.Build(); e == nil {
		t.Fatal("dangling edge accepted")
	}
}
