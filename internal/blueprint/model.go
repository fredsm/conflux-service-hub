// Package blueprint defines configuration-only, reusable Flux templates.
package blueprint

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

const (
	APIVersion    = "conflux/blueprint/v1alpha1"
	MaxBytes      = 128 << 10
	MaxBlueprints = 128
	MaxRevisions  = 128
	MaxServices   = 32
	MaxParameters = 64
	MaxBindings   = 64
)

var ErrInvalid = errors.New("invalid blueprint")
var identifier = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")
var fieldName = regexp.MustCompile("^[a-z][a-z0-9_]{0,62}$")

type Parameter struct {
	ID       string          `json:"id"`
	Type     string          `json:"type"` // string, integer, boolean
	Required bool            `json:"required"`
	Default  json.RawMessage `json:"default,omitempty"`
}

// ResourceBinding is a named, typed requirement, not a resource creation or
// authorization. Defaults are references only; actual resolution is deferred.
type ResourceBinding struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	ResourceID string `json:"resource_id,omitempty"`
}

type ParameterBinding struct {
	Parameter string `json:"parameter"`
	Target    string `json:"target"` // name, enabled, or settings.<existing scalar key>
}

// Definition.ID in a Service is a template-local service key, never an
// ownership claim on an existing Flux. Deployment IDs are resolved later.
type Service struct {
	Definition flux.Definition    `json:"definition"`
	DependsOn  []string           `json:"depends_on,omitempty"`
	Parameters []ParameterBinding `json:"parameters,omitempty"`
	Resources  []string           `json:"resources,omitempty"`
}

type Definition struct {
	APIVersion  string            `json:"api_version"`
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Parameters  []Parameter       `json:"parameters,omitempty"`
	Resources   []ResourceBinding `json:"resources,omitempty"`
	Services    []Service         `json:"services"`
}

func validText(s string, max int) bool {
	return utf8.ValidString(s) && len(s) <= max && strings.TrimSpace(s) != ""
}

func scalar(raw json.RawMessage, kind string) bool {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false
	}
	switch kind {
	case "string":
		var v string
		return json.Unmarshal(raw, &v) == nil && utf8.ValidString(v) && len(v) <= 8192
	case "integer":
		var v int64
		return json.Unmarshal(raw, &v) == nil
	case "boolean":
		var v bool
		return json.Unmarshal(raw, &v) == nil
	}
	return false
}

func resourceKind(kind string) bool {
	switch kind {
	case "storage", "cache-policy", "file-share", "upstream", "profile", "policy", "pipeline", "trust", "secret-ref", "listener", "route", "certificate-profile", "network-endpoint", "destination-policy":
		return true
	}
	return false
}

// Validate is structural only. It never opens sockets, reads Vault values,
// reserves resources, mutates Fluxes, or promises an executable deployment.
func (d Definition) Validate() error {
	if d.APIVersion != APIVersion || !identifier.MatchString(d.ID) || !validText(d.Name, 128) || !utf8.ValidString(d.Description) || len(d.Description) > 2048 || len(d.Services) == 0 || len(d.Services) > MaxServices || len(d.Parameters) > MaxParameters || len(d.Resources) > MaxBindings {
		return ErrInvalid
	}
	raw, e := json.Marshal(d)
	if e != nil || len(raw) > MaxBytes {
		return ErrInvalid
	}
	params := map[string]string{}
	for _, p := range d.Parameters {
		if !identifier.MatchString(p.ID) || params[p.ID] != "" || (p.Type != "string" && p.Type != "integer" && p.Type != "boolean") || (p.Required && len(p.Default) != 0) || (!p.Required && !scalar(p.Default, p.Type)) {
			return ErrInvalid
		}
		params[p.ID] = p.Type
	}
	resources := map[string]bool{}
	for _, r := range d.Resources {
		if !identifier.MatchString(r.ID) || resources[r.ID] || !resourceKind(r.Kind) || (r.ResourceID != "" && !identifier.MatchString(r.ResourceID)) {
			return ErrInvalid
		}
		resources[r.ID] = true
	}
	services := map[string]Service{}
	for _, s := range d.Services {
		f := s.Definition
		if f.Validate() != nil || !validText(f.Name, 128) || len(f.ResourceRefs) > 64 || len(s.DependsOn) > MaxServices || len(s.Parameters) > MaxBindings || len(s.Resources) > MaxBindings {
			return ErrInvalid
		}
		if _, ok := services[f.ID]; ok {
			return ErrInvalid
		}
		if !validFlux(f) {
			return ErrInvalid
		}
		seen := map[string]bool{}
		for _, r := range f.ResourceRefs {
			if !vault.ValidID(r) || seen[r] {
				return ErrInvalid
			}
			seen[r] = true
		}
		for _, r := range []string{f.PolicyRef, f.RequestPipeline, f.ResponsePipeline} {
			if r != "" && !vault.ValidID(r) {
				return ErrInvalid
			}
		}
		var settings map[string]json.RawMessage
		if json.Unmarshal(f.Settings, &settings) != nil {
			return ErrInvalid
		}
		targets := map[string]bool{}
		for _, b := range s.Parameters {
			kind := params[b.Parameter]
			if kind == "" || targets[b.Target] {
				return ErrInvalid
			}
			targets[b.Target] = true
			switch b.Target {
			case "name":
				if kind != "string" {
					return ErrInvalid
				}
			case "enabled":
				if kind != "boolean" {
					return ErrInvalid
				}
			default:
				key, ok := strings.CutPrefix(b.Target, "settings.")
				if !ok || !fieldName.MatchString(key) || !scalar(settings[key], kind) {
					return ErrInvalid
				}
			}
		}
		seen = map[string]bool{}
		for _, r := range s.Resources {
			if !resources[r] || seen[r] {
				return ErrInvalid
			}
			seen[r] = true
		}
		services[f.ID] = s
	}
	// DFS with bounded graph size; reject unknown, repeated and cyclic edges.
	visiting := map[string]uint8{}
	var visit func(string) bool
	visit = func(id string) bool {
		if visiting[id] == 1 {
			return false
		}
		if visiting[id] == 2 {
			return true
		}
		s, ok := services[id]
		if !ok {
			return false
		}
		visiting[id] = 1
		seen := map[string]bool{}
		for _, dep := range s.DependsOn {
			if seen[dep] || !visit(dep) {
				return false
			}
			seen[dep] = true
		}
		visiting[id] = 2
		return true
	}
	for id := range services {
		if !visit(id) {
			return ErrInvalid
		}
	}
	return nil
}

func validFlux(d flux.Definition) bool {
	if len(d.Settings) == 0 || len(d.Settings) > 32<<10 || strictJSON(d.Settings) != nil {
		return false
	}
	if flux.IsNetworkType(d.Type) {
		_, e := flux.NetworkSettingsFor(d)
		return e == nil
	}
	p, e := flux.DraftSettingsDefinition(d)
	if e != nil || p.Runtime != flux.Embedded {
		return false
	}
	switch {
	case flux.IsHTTPType(p.Type):
		_, e = flux.HTTPSettingsFor(p)
	case flux.IsDirectType(p.Type):
		_, e = flux.DirectSettingsFor(p)
	case p.Type == flux.CDNType:
		_, e = flux.CDNSettingsFor(p)
	case flux.IsFileServiceType(p.Type):
		_, e = flux.FileSettingsFor(p)
	default:
		return false
	}
	return e == nil
}

// UnmarshalJSON makes nested template definitions strict even when a caller
// uses the standard JSON decoder. Reject duplicate keys and excessive depth
// before decoding into the typed contracts.
func (d *Definition) UnmarshalJSON(raw []byte) error {
	if len(raw) > MaxBytes || !utf8.Valid(raw) || strictJSON(raw) != nil {
		return ErrInvalid
	}
	type plain Definition
	var out plain
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&out) != nil || dec.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	parsed := Definition(out)
	if parsed.Validate() != nil {
		return ErrInvalid
	}
	*d = parsed
	return nil
}

func strictJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 24 {
			return ErrInvalid
		}
		tok, e := dec.Token()
		if e != nil {
			return ErrInvalid
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				t, e := dec.Token()
				k, ok := t.(string)
				folded := strings.ToLower(k)
				if e != nil || !ok || seen[folded] {
					return ErrInvalid
				}
				seen[folded] = true
				if walk(depth+1) != nil {
					return ErrInvalid
				}
			}
			if t, e := dec.Token(); e != nil || t != json.Delim('}') {
				return ErrInvalid
			}
		case json.Delim('['):
			for dec.More() {
				if walk(depth+1) != nil {
					return ErrInvalid
				}
			}
			if t, e := dec.Token(); e != nil || t != json.Delim(']') {
				return ErrInvalid
			}
		}
		return nil
	}
	if walk(0) != nil || dec.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}
