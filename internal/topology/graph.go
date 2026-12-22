package topology

import (
	"fmt"
	"sort"
)

type Vertex struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Ref      string `json:"ref"`
	Revision uint64 `json:"revision,omitempty"`
}
type Edge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Relation string `json:"relation"`
}
type Graph struct {
	Vertices []Vertex `json:"vertices"`
	Edges    []Edge   `json:"edges"`
}
type GraphBuilder struct {
	vertices map[string]Vertex
	edges    map[Edge]bool
	invalid  bool
}

func NewGraph() *GraphBuilder {
	return &GraphBuilder{vertices: map[string]Vertex{}, edges: map[Edge]bool{}}
}
func (g *GraphBuilder) Vertex(kind, ref string, rev uint64) string {
	if !ValidID(kind) || !ValidID(ref) {
		g.invalid = true
		return ""
	}
	id := kind + ":" + ref
	if rev != 0 {
		id = fmt.Sprintf("%s@%d", id, rev)
	}
	if _, ok := g.vertices[id]; !ok {
		if len(g.vertices) >= MaxGraphVertices {
			g.invalid = true
			return ""
		}
		g.vertices[id] = Vertex{ID: id, Kind: kind, Ref: ref, Revision: rev}
	}
	return id
}
func (g *GraphBuilder) Link(from, to, relation string) {
	if !ValidID(relation) || from == "" || to == "" {
		g.invalid = true
		return
	}
	if _, ok := g.vertices[from]; !ok {
		g.invalid = true
		return
	}
	if _, ok := g.vertices[to]; !ok {
		g.invalid = true
		return
	}
	edge := Edge{From: from, To: to, Relation: relation}
	if !g.edges[edge] && len(g.edges) >= MaxGraphEdges {
		g.invalid = true
		return
	}
	g.edges[edge] = true
}
func (g *GraphBuilder) Build() (Graph, error) {
	if g.invalid {
		return Graph{}, ErrInvalid
	}
	out := Graph{Vertices: []Vertex{}, Edges: []Edge{}}
	for _, v := range g.vertices {
		out.Vertices = append(out.Vertices, v)
	}
	for e := range g.edges {
		out.Edges = append(out.Edges, e)
	}
	sort.Slice(out.Vertices, func(i, j int) bool { return out.Vertices[i].ID < out.Vertices[j].ID })
	sort.Slice(out.Edges, func(i, j int) bool {
		a, b := out.Edges[i], out.Edges[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		return a.Relation < b.Relation
	})
	return out, nil
}
