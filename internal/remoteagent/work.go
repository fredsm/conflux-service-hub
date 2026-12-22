package remoteagent

import (
	"encoding/json"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

const (
	StaticFeature  = "static-direct-v1"
	MaxAssignments = 4
	MaxStaticBytes = 1024
	LeaseSeconds   = 30
)

func StaticCapability() topology.Capability {
	return topology.Capability{Type: flux.DirectHandlerType, Runtime: flux.Embedded}
}
func (h Heartbeat) StaticEnabled() bool {
	return len(h.Features) == 2 && h.Features[0] == "heartbeat-v1" && h.Features[1] == StaticFeature && len(h.Capabilities) == 1 && h.Capabilities[0] == StaticCapability()
}
func SupportsStatic(c []topology.Capability) bool {
	for _, v := range c {
		if v == StaticCapability() {
			return true
		}
	}
	return false
}

type StaticGrant struct {
	ID           string   `json:"id"`
	Revision     uint64   `json:"revision"`
	FluxID       string   `json:"flux_id"`
	FluxRevision uint64   `json:"flux_revision"`
	Format       string   `json:"format"`
	Body         string   `json:"body"`
	Methods      []string `json:"methods"`
}

func (g StaticGrant) Validate() error {
	if !topology.ValidID(g.ID) || !topology.ValidID(g.FluxID) || g.Revision == 0 || g.Revision > 128 || g.FluxRevision == 0 || g.FluxRevision >= 1<<63 || len(g.Body) == 0 || len(g.Body) > MaxStaticBytes || !utf8.ValidString(g.Body) || (g.Format != "text" && g.Format != "json") || g.Format == "json" && !json.Valid([]byte(g.Body)) || len(g.Methods) < 1 || len(g.Methods) > 2 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, m := range g.Methods {
		if (m != "GET" && m != "HEAD") || seen[m] {
			return ErrInvalid
		}
		seen[m] = true
	}
	return nil
}
func (g StaticGrant) Allows(m string) bool {
	for _, x := range g.Methods {
		if x == m {
			return true
		}
	}
	return false
}

// BuildGrant reuses Core's typed Direct Handler validator; it does not
// serialize arbitrary Flux definitions or resolve any dependency.
func BuildGrant(id string, revision uint64, d flux.Definition, fluxRevision uint64) (StaticGrant, error) {
	var g StaticGrant
	if !d.Enabled || d.Runtime != flux.Embedded || d.Type != flux.DirectHandlerType || d.WorkerGroup != "" || d.WorkerGroupRevision != 0 || len(d.ResourceRefs) != 0 || len(d.SecretRefs) != 0 || d.PolicyRef != "" || d.RequestPipeline != "" || d.ResponsePipeline != "" || d.RequestPipelineRevision != 0 || d.ResponsePipelineRevision != 0 {
		return g, ErrInvalid
	}
	cfg, e := flux.DirectSettingsFor(d)
	if e != nil || cfg.Mode != "static" {
		return g, ErrInvalid
	}
	methods := append([]string(nil), cfg.Methods...)
	sort.Strings(methods)
	g = StaticGrant{ID: id, Revision: revision, FluxID: d.ID, FluxRevision: fluxRevision, Format: string(cfg.StaticFormat), Body: cfg.StaticBody, Methods: methods}
	if g.Validate() != nil {
		return StaticGrant{}, ErrInvalid
	}
	return g, nil
}

type Observation struct {
	ID       string `json:"id"`
	Revision uint64 `json:"revision"`
}

func (o Observation) valid() bool {
	return topology.ValidID(o.ID) && o.Revision > 0 && o.Revision <= 128
}

type Task struct {
	ID                 string `json:"id"`
	AssignmentID       string `json:"assignment_id"`
	AssignmentRevision uint64 `json:"assignment_revision"`
	Method             string `json:"method"`
}

func (t Task) valid() bool {
	return topology.ValidID(t.ID) && topology.ValidID(t.AssignmentID) && t.AssignmentRevision > 0 && t.AssignmentRevision <= 128 && (t.Method == "GET" || t.Method == "HEAD")
}

type Result struct {
	Task   Task   `json:"task"`
	Format string `json:"format"`
	Body   string `json:"body"`
}

func (r Result) valid() bool {
	return r.Task.valid() && (r.Format == "text" || r.Format == "json") && len(r.Body) <= MaxStaticBytes && utf8.ValidString(r.Body) && (r.Task.Method != "HEAD" || r.Body == "") && (r.Task.Method == "HEAD" || r.Format != "json" || json.Valid([]byte(r.Body)))
}
func (r Result) Matches(g StaticGrant, t Task) bool {
	if !r.valid() || r.Task != t || g.ID != t.AssignmentID || g.Revision != t.AssignmentRevision || !g.Allows(t.Method) || r.Format != g.Format {
		return false
	}
	if t.Method == "HEAD" {
		return r.Body == ""
	}
	return r.Body == g.Body
}
func (h Heartbeat) validateWork() error {
	if !h.StaticEnabled() {
		if len(h.Features) != 1 || h.Features[0] != "heartbeat-v1" || len(h.Capabilities) != 0 || len(h.Observed) != 0 || h.Result != nil {
			return ErrInvalid
		}
		return nil
	}
	if len(h.Observed) > MaxAssignments {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, o := range h.Observed {
		if !o.valid() || seen[o.ID] {
			return ErrInvalid
		}
		seen[o.ID] = true
	}
	if h.Result != nil && !h.Result.valid() {
		return ErrInvalid
	}
	return nil
}
func (a Ack) validateWork(h Heartbeat) error {
	if !h.StaticEnabled() {
		if a.LeaseSeconds != 0 || len(a.Assignments) != 0 || a.Task != nil {
			return ErrInvalid
		}
		return nil
	}
	if a.LeaseSeconds != LeaseSeconds || len(a.Assignments) > MaxAssignments {
		return ErrInvalid
	}
	grants := map[string]StaticGrant{}
	for _, g := range a.Assignments {
		if g.Validate() != nil {
			return ErrInvalid
		}
		if _, ok := grants[g.ID]; ok {
			return ErrInvalid
		}
		grants[g.ID] = g
	}
	if a.Task != nil {
		t := *a.Task
		g, ok := grants[t.AssignmentID]
		if !ok || !t.valid() || g.Revision != t.AssignmentRevision || !g.Allows(t.Method) {
			return ErrInvalid
		}
	}
	return nil
}

// Supervisor owns only a short-lived in-memory static runtime. No socket,
// subprocess, disk state, caller body or arbitrary request metadata exists.
type Supervisor struct {
	grants   map[string]StaticGrant
	deadline time.Time
}

func (s *Supervisor) Clear() { s.grants = nil; s.deadline = time.Time{} }
func (s *Supervisor) Observe(now time.Time) []Observation {
	if !now.Before(s.deadline) {
		s.Clear()
		return nil
	}
	out := make([]Observation, 0, len(s.grants))
	for _, g := range s.grants {
		out = append(out, Observation{ID: g.ID, Revision: g.Revision})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// The lease starts at request initiation (monotonic local time), never at
// receipt; an old delayed acknowledgement cannot extend its own authority.
func (s *Supervisor) Apply(h Heartbeat, a Ack, started, now time.Time) (*Result, error) {
	s.Clear()
	if a.Validate(h) != nil || !h.StaticEnabled() || started.IsZero() || now.Before(started) || !now.Before(started.Add(LeaseSeconds*time.Second)) {
		return nil, ErrInvalid
	}
	s.deadline = started.Add(LeaseSeconds * time.Second)
	s.grants = map[string]StaticGrant{}
	for _, g := range a.Assignments {
		s.grants[g.ID] = g
	}
	if a.Task == nil {
		return nil, nil
	}
	return s.Execute(*a.Task, now)
}
func (s *Supervisor) Execute(t Task, now time.Time) (*Result, error) {
	if !now.Before(s.deadline) {
		s.Clear()
		return nil, ErrUnauthorized
	}
	g, ok := s.grants[t.AssignmentID]
	if !ok || !t.valid() || g.Revision != t.AssignmentRevision || !g.Allows(t.Method) {
		return nil, ErrUnauthorized
	}
	r := &Result{Task: t, Format: g.Format, Body: g.Body}
	if t.Method == "HEAD" {
		r.Body = ""
	}
	return r, nil
}
