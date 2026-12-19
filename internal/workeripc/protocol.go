// Package workeripc implements a local, metadata-only registration protocol.
// It grants no runtime execution, live authorization, or secret resolution.
package workeripc

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	Version              = 1
	MaxFrame             = 1 << 20
	MaxAssignments       = 64
	MaxPins              = 128
	MaxDefinition        = 32 << 10
	MaxConnections       = 16
	RegistrationTimeout  = 5 * time.Second
	TicketLifetime       = 30 * time.Second
	RegistrationLifetime = 60 * time.Second
)

var (
	ErrProtocol    = errors.New("invalid worker protocol")
	ErrDenied      = errors.New("worker registration denied")
	ErrUnavailable = errors.New("worker snapshot unavailable")
	ErrUnsupported = errors.New("worker IPC requires Linux")
)
var idPattern = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

func validID(s string) bool       { return idPattern.MatchString(s) }
func validRevision(n uint64) bool { return n > 0 && n < 1<<63 }

type Peer struct {
	UID uint32
	GID uint32
	PID int32
}

func (p Peer) valid() bool { return p.UID != 0 && p.PID > 0 }

type Assignment struct {
	FluxID   string `json:"flux_id"`
	Revision uint64 `json:"revision"`
}

// Plan is created by the trusted Core supervisor, not supplied by a worker.
type Plan struct {
	WorkerID      string       `json:"worker_id"`
	Mode          string       `json:"mode"`
	GroupID       string       `json:"group_id,omitempty"`
	GroupRevision uint64       `json:"group_revision,omitempty"`
	Assignments   []Assignment `json:"assignments"`
}

func (p Plan) Validate() error {
	if !validID(p.WorkerID) || len(p.Assignments) < 1 || len(p.Assignments) > MaxAssignments {
		return ErrProtocol
	}
	switch p.Mode {
	case "shared-worker":
		if !validID(p.GroupID) || !validRevision(p.GroupRevision) {
			return ErrProtocol
		}
	case "dedicated-worker":
		if p.GroupID != "" || p.GroupRevision != 0 || len(p.Assignments) != 1 {
			return ErrProtocol
		}
	default:
		return ErrProtocol
	}
	seen := map[string]bool{}
	for _, a := range p.Assignments {
		if !validID(a.FluxID) || !validRevision(a.Revision) || seen[a.FluxID] {
			return ErrProtocol
		}
		seen[a.FluxID] = true
	}
	return nil
}
func (p Plan) Clone() Plan { p.Assignments = slices.Clone(p.Assignments); return p }
func (p Plan) equal(q Plan) bool {
	return p.WorkerID == q.WorkerID && p.Mode == q.Mode && p.GroupID == q.GroupID && p.GroupRevision == q.GroupRevision && slices.Equal(p.Assignments, q.Assignments)
}

type Pin struct {
	Kind     string `json:"kind"` // resource, pipeline, vault-reference, tls-material
	ID       string `json:"id"`
	Revision uint64 `json:"revision"`
	Version  uint64 `json:"version,omitempty"` // value version, never value
}

func (p Pin) valid() bool {
	if !validID(p.ID) || !validRevision(p.Revision) {
		return false
	}
	switch p.Kind {
	case "resource", "pipeline":
		return p.Version == 0
	case "vault-reference", "tls-material":
		return validRevision(p.Version)
	default:
		return false
	}
}

type GroupLimits struct {
	MaxFluxes       int   `json:"max_fluxes"`
	MemoryBytes     int64 `json:"memory_bytes"`
	CPUQuotaPercent int   `json:"cpu_quota_percent"`
}
type FluxSnapshot struct {
	Assignment Assignment      `json:"assignment"`
	Definition json.RawMessage `json:"definition"` // canonical typed Flux configuration; no resolved Vault values
	Pins       []Pin           `json:"pins"`
}
type Snapshot struct {
	Plan   Plan           `json:"plan"`
	Limits *GroupLimits   `json:"limits,omitempty"`
	Fluxes []FluxSnapshot `json:"fluxes"`
}

// Validate independently fences the returned snapshot to the exact plan.
// A metadata snapshot is never a traffic-admission or execution grant.
func (s Snapshot) Validate(p Plan) error {
	if p.Validate() != nil || !s.Plan.equal(p) || len(s.Fluxes) != len(p.Assignments) {
		return ErrProtocol
	}
	if p.Mode == "shared-worker" {
		l := s.Limits
		if l == nil || l.MaxFluxes < len(p.Assignments) || l.MaxFluxes > MaxAssignments || l.MemoryBytes < 0 || (l.MemoryBytes != 0 && (l.MemoryBytes < 64<<20 || l.MemoryBytes > 64<<30)) || l.CPUQuotaPercent < 0 || l.CPUQuotaPercent > 6400 {
			return ErrProtocol
		}
	} else if s.Limits != nil {
		return ErrProtocol
	}
	for i, f := range s.Fluxes {
		if f.Assignment != p.Assignments[i] || len(f.Definition) == 0 || len(f.Definition) > MaxDefinition || len(f.Pins) > MaxPins || validateJSON(f.Definition) != nil {
			return ErrProtocol
		}
		var d struct {
			ID       string `json:"id"`
			Runtime  string `json:"runtime"`
			Enabled  bool   `json:"enabled"`
			Group    string `json:"workerGroup"`
			GroupRev uint64 `json:"workerGroupRevision"`
		}
		if json.Unmarshal(f.Definition, &d) != nil || d.ID != f.Assignment.FluxID || d.Runtime != p.Mode || !d.Enabled || d.Group != p.GroupID || d.GroupRev != p.GroupRevision {
			return ErrProtocol
		}
		seen := map[Pin]bool{}
		for _, pin := range f.Pins {
			if !pin.valid() {
				return ErrProtocol
			}
			if seen[pin] {
				return ErrProtocol
			}
			seen[pin] = true
		}
	}
	return nil
}

type registerRequest struct {
	Version   int    `json:"version"`
	Operation string `json:"operation"`
	WorkerID  string `json:"worker_id"`
	Ticket    string `json:"ticket"`
}
type registerReply struct {
	Version  int       `json:"version"`
	Code     string    `json:"code"` // registered, denied, unsupported_version, unavailable
	Snapshot *Snapshot `json:"snapshot,omitempty"`
}

// walk rejects duplicate JSON keys (including escaped spellings), excessive
// nesting and trailing values before decoding into a particular wire type.
func walk(d *json.Decoder, depth int) error {
	if depth > 32 {
		return ErrProtocol
	}
	t, e := d.Token()
	if e != nil {
		return ErrProtocol
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			key, ok := k.(string)
			key = strings.ToLower(key)
			if e != nil || !ok || seen[key] {
				return ErrProtocol
			}
			seen[key] = true
			if e = walk(d, depth+1); e != nil {
				return e
			}
		}
		t, e = d.Token()
		if e != nil || t != json.Delim('}') {
			return ErrProtocol
		}
	case json.Delim('['):
		for d.More() {
			if e = walk(d, depth+1); e != nil {
				return e
			}
		}
		t, e = d.Token()
		if e != nil || t != json.Delim(']') {
			return ErrProtocol
		}
	case json.Delim('}'), json.Delim(']'):
		return ErrProtocol
	}
	return nil
}
func validateJSON(data []byte) error {
	if !utf8.Valid(data) {
		return ErrProtocol
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if walk(d, 0) != nil {
		return ErrProtocol
	}
	if _, e := d.Token(); e != io.EOF {
		return ErrProtocol
	}
	return nil
}
func decode(data []byte, out any) error {
	if validateJSON(data) != nil {
		return ErrProtocol
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return ErrProtocol
	}
	return nil
}
func readFrame(r io.Reader, out any) error {
	var header [4]byte
	if _, e := io.ReadFull(r, header[:]); e != nil {
		return e
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > MaxFrame {
		return ErrProtocol
	}
	data := make([]byte, int(n))
	if _, e := io.ReadFull(r, data); e != nil {
		return e
	}
	defer clear(data)
	return decode(data, out)
}
func encodeFrame(v any) ([]byte, error) {
	data, e := json.Marshal(v)
	if e != nil {
		return nil, ErrProtocol
	}
	defer clear(data)
	if len(data) == 0 || len(data) > MaxFrame {
		return nil, ErrProtocol
	}
	frame := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(data)))
	copy(frame[4:], data)
	return frame, nil
}
func writeFrame(w io.Writer, v any) error {
	frame, e := encodeFrame(v)
	if e != nil {
		return e
	}
	defer clear(frame)
	for len(frame) > 0 {
		n, e := w.Write(frame)
		if e != nil {
			return e
		}
		if n <= 0 || n > len(frame) {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}
