// Package topology defines metadata-only nodes and advisory placement.
package topology

import (
	"errors"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

const (
	LocalID          = "local-core"
	MaxNodes         = 64
	MaxRevisions     = 128
	MaxLabels        = 16
	MaxCapabilities  = 64
	MaxGraphVertices = 2048
	MaxGraphEdges    = 4096
)

var ErrInvalid = errors.New("invalid topology configuration")
var idPattern = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")
var labelPattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

func ValidID(id string) bool { return idPattern.MatchString(id) }

type Capability struct {
	Type    string       `json:"type"`
	Runtime flux.Runtime `json:"runtime"`
}

func (c Capability) valid() bool {
	return ValidID(c.Type) && (c.Runtime == flux.Embedded || flux.IsWorkerRuntime(c.Runtime))
}

type Node struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	Kind                 string            `json:"kind"`
	Enabled              bool              `json:"enabled"`
	Labels               map[string]string `json:"labels,omitempty"`
	ExpectedCapabilities []Capability      `json:"expected_capabilities,omitempty"`
}

func validLabels(labels map[string]string) bool {
	if len(labels) > MaxLabels {
		return false
	}
	for k, v := range labels {
		if !labelPattern.MatchString(k) || !labelPattern.MatchString(v) {
			return false
		}
	}
	return true
}
func (n Node) Validate() error {
	if !ValidID(n.ID) || !utf8.ValidString(n.Name) || strings.TrimSpace(n.Name) == "" || len(n.Name) > 128 || !validLabels(n.Labels) || len(n.ExpectedCapabilities) > MaxCapabilities {
		return ErrInvalid
	}
	if n.ID == LocalID {
		if n.Kind != "local" || !n.Enabled || len(n.ExpectedCapabilities) != 0 {
			return ErrInvalid
		}
	} else if n.Kind != "remote" {
		return ErrInvalid
	}
	seen := map[Capability]bool{}
	for _, c := range n.ExpectedCapabilities {
		if !c.valid() || seen[c] {
			return ErrInvalid
		}
		seen[c] = true
	}
	return nil
}

type NodeRecord struct {
	Definition Node   `json:"definition"`
	Revision   uint64 `json:"revision"`
}
type NodeView struct {
	NodeRecord
	State        string       `json:"state"`
	CoreIdentity string       `json:"core_identity,omitempty"`
	Capabilities []Capability `json:"capabilities"`
}
type Constraints struct {
	AllowedNodes   []string          `json:"allowed_nodes,omitempty"`
	RequiredLabels map[string]string `json:"required_labels,omitempty"`
}

func (c Constraints) Validate() error {
	if len(c.AllowedNodes) > MaxNodes || !validLabels(c.RequiredLabels) {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, id := range c.AllowedNodes {
		if !ValidID(id) || seen[id] {
			return ErrInvalid
		}
		seen[id] = true
	}
	return nil
}

type Candidate struct {
	NodeID            string   `json:"node_id"`
	NodeRevision      uint64   `json:"node_revision"`
	MatchesCapability bool     `json:"matches_capability"`
	Eligible          bool     `json:"eligible"`
	Reasons           []string `json:"reasons"`
}
type ServicePlacement struct {
	FluxID       string       `json:"flux_id"`
	FluxRevision uint64       `json:"flux_revision,omitempty"`
	Type         string       `json:"type"`
	Runtime      flux.Runtime `json:"runtime"`
	Enabled      bool         `json:"enabled"`
	SelectedNode string       `json:"selected_node"`
	Candidates   []Candidate  `json:"candidates"`
}

// Evaluate never selects an unverified node. Local checks are supplied by
// the trusted Core, not the request or a declared remote capability.
func Evaluate(d flux.Definition, revision uint64, nodes []NodeView, c Constraints, localReasons []string) (ServicePlacement, error) {
	out := ServicePlacement{FluxID: d.ID, FluxRevision: revision, Type: d.Type, Runtime: d.Runtime, Enabled: d.Enabled, Candidates: []Candidate{}}
	if d.Validate() != nil || c.Validate() != nil || len(nodes) > MaxNodes {
		return out, ErrInvalid
	}
	known := map[string]bool{}
	for _, n := range nodes {
		if n.Definition.Validate() != nil || n.Revision == 0 || known[n.Definition.ID] {
			return out, ErrInvalid
		}
		known[n.Definition.ID] = true
	}
	allowed := map[string]bool{}
	for _, id := range c.AllowedNodes {
		if !known[id] {
			return out, ErrInvalid
		}
		allowed[id] = true
	}
	ordered := append([]NodeView(nil), nodes...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Definition.ID < ordered[j].Definition.ID })
	for _, n := range ordered {
		node := n.Definition
		x := Candidate{NodeID: node.ID, NodeRevision: n.Revision, Reasons: []string{}}
		caps := n.Capabilities
		if node.ID != LocalID {
			caps = node.ExpectedCapabilities
		}
		for _, cap := range caps {
			if cap.Type == d.Type && cap.Runtime == d.Runtime {
				x.MatchesCapability = true
			}
		}
		if !node.Enabled {
			x.Reasons = append(x.Reasons, "node_disabled")
		}
		if len(allowed) > 0 && !allowed[node.ID] {
			x.Reasons = append(x.Reasons, "node_not_allowed")
		}
		for k, v := range c.RequiredLabels {
			if node.Labels[k] != v {
				x.Reasons = append(x.Reasons, "label_mismatch")
				break
			}
		}
		if !x.MatchesCapability {
			x.Reasons = append(x.Reasons, "capability_unavailable")
		}
		if node.ID != LocalID {
			x.Reasons = append(x.Reasons, "explicit_remote_assignment_required")
		} else {
			if n.State != "local" {
				x.Reasons = append(x.Reasons, "core_unavailable")
			}
			x.Reasons = append(x.Reasons, localReasons...)
		}
		x.Eligible = len(x.Reasons) == 0
		if x.Eligible {
			out.SelectedNode = node.ID
		}
		out.Candidates = append(out.Candidates, x)
	}
	return out, nil
}
