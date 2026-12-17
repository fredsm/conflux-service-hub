// Package processing defines the bounded, declarative processing library.
package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"
	"unicode/utf8"
)

const (
	APIVersion         = "conflux/pipeline/v1alpha1"
	MaxDefinitionBytes = 32 << 10
	MaxSteps           = 32
	MaxPayloadBytes    = 8 << 20
	MaxDurationMillis  = 30000
)

var (
	ErrDefinition = errors.New("invalid_pipeline_definition")
	ErrLimit      = errors.New("processing_limit")
	ErrBusy       = errors.New("processing_busy")
	ErrRejected   = errors.New("processing_rejected")
	ErrCanceled   = errors.New("processing_canceled")
	ErrTimeout    = errors.New("processing_timeout")
	identifier    = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")
)

type Direction string

const (
	Request  Direction = "request"
	Response Direction = "response"
	Direct   Direction = "direct"
)

type Format string

const (
	Bytes Format = "bytes"
	Text  Format = "text"
	JSON  Format = "json"
)

type Limits struct {
	InputBytes        int `json:"input_bytes"`
	IntermediateBytes int `json:"intermediate_bytes"`
	OutputBytes       int `json:"output_bytes"`
	DurationMillis    int `json:"duration_millis"`
}

type Step struct {
	ID         string `json:"id"`
	Operation  string `json:"operation"`
	LimitBytes int    `json:"limit_bytes,omitempty"`
}

type Definition struct {
	APIVersion   string      `json:"apiVersion"`
	ID           string      `json:"id"`
	Name         string      `json:"name"`
	Directions   []Direction `json:"directions"`
	InputFormat  Format      `json:"input_format"`
	OutputFormat Format      `json:"output_format"`
	Limits       Limits      `json:"limits"`
	Steps        []Step      `json:"steps"`
}

// Descriptor advertises the actual compiled operations, not future roadmap
// entries. All current steps preserve the input format and require buffering.
// No current operation accepts dependency references or secrets.
type Descriptor struct {
	ID                   string `json:"id"`
	Buffering            bool   `json:"buffering"`
	PreservesFormat      bool   `json:"preserves_format"`
	RequiresDependencies bool   `json:"requires_dependencies"`
}

func Catalog() []Descriptor {
	return []Descriptor{
		{ID: "identity", Buffering: true, PreservesFormat: true},
		{ID: "require-nonempty", Buffering: true, PreservesFormat: true},
		{ID: "limit-bytes", Buffering: true, PreservesFormat: true},
	}
}
func ValidID(id string) bool { return identifier.MatchString(id) }

func (d Definition) Validate() error {
	if d.APIVersion != APIVersion || !ValidID(d.ID) || len(d.Name) == 0 || len(d.Name) > 128 || !utf8.ValidString(d.Name) {
		return ErrDefinition
	}
	if len(d.Directions) == 0 || len(d.Directions) > 3 {
		return ErrDefinition
	}
	directions := map[Direction]bool{}
	for _, dir := range d.Directions {
		if (dir != Request && dir != Response && dir != Direct) || directions[dir] {
			return ErrDefinition
		}
		directions[dir] = true
	}
	if d.InputFormat != Bytes && d.InputFormat != Text && d.InputFormat != JSON {
		return ErrDefinition
	}
	if d.OutputFormat != d.InputFormat {
		return ErrDefinition
	}
	l := d.Limits
	for _, n := range []int{l.InputBytes, l.IntermediateBytes, l.OutputBytes} {
		if n < 1 || n > MaxPayloadBytes {
			return ErrDefinition
		}
	}
	if l.DurationMillis < 1 || l.DurationMillis > MaxDurationMillis || len(d.Steps) == 0 || len(d.Steps) > MaxSteps {
		return ErrDefinition
	}
	seen := map[string]bool{}
	for _, step := range d.Steps {
		if !ValidID(step.ID) || seen[step.ID] {
			return ErrDefinition
		}
		seen[step.ID] = true
		switch step.Operation {
		case "identity", "require-nonempty":
			if step.LimitBytes != 0 {
				return ErrDefinition
			}
		case "limit-bytes":
			if step.LimitBytes < 1 || step.LimitBytes > MaxPayloadBytes {
				return ErrDefinition
			}
		default:
			return ErrDefinition
		}
	}
	return nil
}

// Decode rejects duplicate and unknown fields, null values, excessive
// nesting and trailing data. Configuration is never interpreted as code.
func Decode(raw []byte) (Definition, error) {
	var d Definition
	if len(raw) == 0 || len(raw) > MaxDefinitionBytes || !utf8.Valid(raw) {
		return d, ErrDefinition
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := checkValue(dec, 0); err != nil {
		return d, ErrDefinition
	}
	if _, err := dec.Token(); err != io.EOF {
		return d, ErrDefinition
	}
	dec = json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, ErrDefinition
	}
	return d, d.Validate()
}
func knownKey(s string) bool {
	switch s {
	case "apiVersion", "id", "name", "directions", "input_format", "output_format", "limits", "steps", "input_bytes", "intermediate_bytes", "output_bytes", "duration_millis", "operation", "limit_bytes":
		return true
	}
	return false
}
func checkValue(dec *json.Decoder, depth int) error {
	if depth > 8 {
		return ErrDefinition
	}
	t, err := dec.Token()
	if err != nil || t == nil {
		return ErrDefinition
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			k, ok := key.(string)
			if err != nil || !ok || seen[k] || !knownKey(k) {
				return ErrDefinition
			}
			seen[k] = true
			if err = checkValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return ErrDefinition
		}
	case json.Delim('['):
		for dec.More() {
			if err := checkValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return ErrDefinition
		}
	}
	return nil
}

type Plan struct {
	id         string
	directions map[Direction]bool
	format     Format
	limits     Limits
	steps      []Step
}

// Compile copies all caller-owned mutable data. A Plan can be shared by
// concurrent requests and cannot be edited after publication.
func Compile(d Definition) (*Plan, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	dirs := make(map[Direction]bool, len(d.Directions))
	for _, dir := range d.Directions {
		dirs[dir] = true
	}
	return &Plan{id: d.ID, directions: dirs, format: d.InputFormat, limits: d.Limits, steps: append([]Step(nil), d.Steps...)}, nil
}
func (p *Plan) ID() string              { return p.id }
func (p *Plan) Allows(d Direction) bool { return p != nil && p.directions[d] }
func (p *Plan) Format() Format          { return p.format }
func (p *Plan) Duration() time.Duration {
	return time.Duration(p.limits.DurationMillis) * time.Millisecond
}
