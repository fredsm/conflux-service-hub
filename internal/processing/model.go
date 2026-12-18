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
	ErrDependency = errors.New("processing_dependency_unavailable")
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
	ID         string            `json:"id"`
	Operation  string            `json:"operation"`
	LimitBytes int               `json:"limit_bytes,omitempty"`
	Mapping    *MappingConfig    `json:"mapping,omitempty"`
	Validation *ValidationConfig `json:"validation,omitempty"`
	Conversion *ConversionConfig `json:"conversion,omitempty"`
	Hash       *HashConfig       `json:"hash,omitempty"`
	Crypto     *CryptoConfig     `json:"crypto,omitempty"`
	When       *Condition        `json:"when,omitempty"`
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
// entries. Current steps require buffering; conversion may change format.
// Keyed operations require typed dependencies, never inline key material.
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
		{ID: "json-map", Buffering: true, PreservesFormat: true},
		{ID: "json-validate", Buffering: true, PreservesFormat: true},
		{ID: "convert", Buffering: true},
		{ID: "hash", Buffering: true},
		{ID: "encrypt", Buffering: true, RequiresDependencies: true},
		{ID: "decrypt", Buffering: true, RequiresDependencies: true},
		{ID: "mac", Buffering: true, RequiresDependencies: true},
		{ID: "verify-mac", Buffering: true, RequiresDependencies: true},
		{ID: "sign", Buffering: true, RequiresDependencies: true},
		{ID: "verify-signature", Buffering: true, RequiresDependencies: true},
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
	if d.OutputFormat != Bytes && d.OutputFormat != Text && d.OutputFormat != JSON {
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
	format := d.InputFormat
	for _, step := range d.Steps {
		if !ValidID(step.ID) || seen[step.ID] {
			return ErrDefinition
		}
		seen[step.ID] = true
		if step.When != nil && (format != JSON || !step.When.valid()) {
			return ErrDefinition
		}
		if step.Operation != "hash" && step.Hash != nil {
			return ErrDefinition
		}
		if !isCrypto(step.Operation) && step.Crypto != nil {
			return ErrDefinition
		}
		switch step.Operation {
		case "identity", "require-nonempty":
			if step.LimitBytes != 0 || step.Mapping != nil || step.Validation != nil || step.Conversion != nil {
				return ErrDefinition
			}
		case "limit-bytes":
			if step.LimitBytes < 1 || step.LimitBytes > MaxPayloadBytes || step.Mapping != nil || step.Validation != nil || step.Conversion != nil {
				return ErrDefinition
			}
		case "json-map":
			if format != JSON || step.LimitBytes != 0 || !step.Mapping.valid() || step.Validation != nil || step.Conversion != nil {
				return ErrDefinition
			}
		case "json-validate":
			if format != JSON || step.LimitBytes != 0 || step.Mapping != nil || !step.Validation.valid() || step.Conversion != nil {
				return ErrDefinition
			}
		case "convert":
			if step.LimitBytes != 0 || step.Mapping != nil || step.Validation != nil {
				return ErrDefinition
			}
			next, ok := step.Conversion.formats(format)
			if !ok || step.When != nil && next != format {
				return ErrDefinition
			}
			format = next
		case "hash":
			if step.LimitBytes != 0 || step.Mapping != nil || step.Validation != nil || step.Conversion != nil || step.When != nil {
				return ErrDefinition
			}
			next, ok := step.Hash.format()
			if !ok {
				return ErrDefinition
			}
			format = next
		case "encrypt", "decrypt", "mac", "verify-mac", "sign", "verify-signature":
			if step.LimitBytes != 0 || step.Mapping != nil || step.Validation != nil || step.Conversion != nil || step.Hash != nil || step.When != nil || !step.Crypto.valid(step.Operation, format) {
				return ErrDefinition
			}
			format = Bytes
		default:
			return ErrDefinition
		}
	}
	if format != d.OutputFormat {
		return ErrDefinition
	}
	raw, err := json.Marshal(d)
	if err != nil || len(raw) > MaxDefinitionBytes {
		return ErrDefinition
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
	if err := checkValue(dec, 0, false); err != nil {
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
	case "apiVersion", "id", "name", "directions", "input_format", "output_format", "limits", "steps", "input_bytes", "intermediate_bytes", "output_bytes", "duration_millis", "operation", "limit_bytes", "mapping", "validation", "conversion", "hash", "algorithm", "crypto", "key_ref", "key_version", "aad", "when", "mode", "rules", "action", "from", "path", "value", "to", "required", "type", "min", "max", "min_length", "max_length", "enum", "operator", "encoding", "template", "escape":
		return true
	}
	return false
}
func checkValue(dec *json.Decoder, depth int, literal bool) error {
	if depth > 12 && !literal || depth > MaxJSONDepth+12 {
		return ErrDefinition
	}
	t, err := dec.Token()
	if err != nil || t == nil && !literal {
		return ErrDefinition
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			k, ok := key.(string)
			if err != nil || !ok || seen[k] || !literal && !knownKey(k) {
				return ErrDefinition
			}
			seen[k] = true
			if err = checkValue(dec, depth+1, literal || k == "value" || k == "enum" || k == "min" || k == "max"); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return ErrDefinition
		}
	case json.Delim('['):
		for dec.More() {
			if err := checkValue(dec, depth+1, literal); err != nil {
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
	id           string
	directions   map[Direction]bool
	format       Format
	outputFormat Format
	advanced     bool
	structured   bool
	limits       Limits
	steps        []Step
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
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, ErrDefinition
	}
	var detached Definition
	if err = json.Unmarshal(raw, &detached); err != nil {
		return nil, ErrDefinition
	}
	advanced, structured := false, false
	format := d.InputFormat
	for _, step := range detached.Steps {
		if step.Mapping != nil || step.Validation != nil || step.When != nil {
			advanced = true
			structured = true
		}
		if step.Conversion != nil {
			advanced = true
			next, _ := step.Conversion.formats(format)
			if format == JSON || next == JSON {
				structured = true
			}
			format = next
		}
		if step.Hash != nil {
			advanced = true
			format, _ = step.Hash.format()
		}
		if step.Crypto != nil {
			advanced = true
			format = Bytes
		}
	}
	return &Plan{id: d.ID, directions: dirs, format: d.InputFormat, outputFormat: d.OutputFormat, limits: d.Limits, steps: detached.Steps, advanced: advanced, structured: structured}, nil
}
func (p *Plan) ID() string              { return p.id }
func (p *Plan) Allows(d Direction) bool { return p != nil && p.directions[d] }
func (p *Plan) Format() Format          { return p.format }
func (p *Plan) OutputFormat() Format    { return p.outputFormat }
func (p *Plan) Duration() time.Duration {
	return time.Duration(p.limits.DurationMillis) * time.Millisecond
}

func (p *Plan) InputLimit() int  { return min(p.limits.InputBytes, p.limits.IntermediateBytes) }
func (p *Plan) OutputLimit() int { return p.limits.OutputBytes }
func (p *Plan) OutputMediaType() string {
	media := "application/octet-stream"
	switch p.outputFormat {
	case JSON:
		media = "application/json"
	case Text:
		media = "text/plain; charset=utf-8"
	}
	for i := len(p.steps) - 1; i >= 0; i-- {
		if p.steps[i].Hash != nil || p.steps[i].Crypto != nil {
			break
		}
		if c := p.steps[i].Conversion; c != nil {
			if c.Encoding == "json-to-form" {
				return "application/x-www-form-urlencoded"
			}
			break
		}
	}
	return media
}
