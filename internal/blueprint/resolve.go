package blueprint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"
	"unicode/utf8"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

const MaxDeployments = 128
const MaxPlanBytes = 512 << 10
const MaxPins = 256

// ResolveRequest pins an immutable Blueprint revision. All supplied values
// are non-secret; credential fields in Flux settings accept references only.
type ResolveRequest struct {
	ID                string                     `json:"id"`
	BlueprintID       string                     `json:"blueprint_id"`
	BlueprintRevision uint64                     `json:"blueprint_revision"`
	Parameters        map[string]json.RawMessage `json:"parameters,omitempty"`
	Resources         map[string]string          `json:"resources,omitempty"`
}

func (r *ResolveRequest) UnmarshalJSON(raw []byte) error {
	if len(raw) > MaxBytes || !utf8.Valid(raw) || strictJSON(raw) != nil {
		return ErrInvalid
	}
	type plain ResolveRequest
	var out plain
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&out) != nil || dec.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	*r = ResolveRequest(out)
	return r.Validate()
}

func (r ResolveRequest) Validate() error {
	if !identifier.MatchString(r.ID) || !identifier.MatchString(r.BlueprintID) || r.BlueprintRevision == 0 || r.BlueprintRevision > MaxRevisions || len(r.Parameters) > MaxParameters || len(r.Resources) > MaxBindings {
		return ErrInvalid
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > MaxBytes {
		return ErrInvalid
	}
	return nil
}

type ResolvedResource struct {
	Slot string `json:"slot"`
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

type ResolvedService struct {
	Key        string          `json:"key"`
	Definition flux.Definition `json:"definition"`
	DependsOn  []string        `json:"depends_on,omitempty"`
}

type Pin struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Revision uint64 `json:"revision,omitempty"`
	Digest   string `json:"digest"`
}

type Plan struct {
	Request   ResolveRequest     `json:"request"`
	Resources []ResolvedResource `json:"resources"`
	Services  []ResolvedService  `json:"services"`
	Pins      []Pin              `json:"pins"`
	Token     string             `json:"token,omitempty"`
}

// Seal hashes the exact resolved plan, including observed dependency pins.
// The token is a concurrency fence, not an authentication credential.
func (p *Plan) Seal() error {
	p.Token = ""
	sort.Slice(p.Pins, func(i, j int) bool {
		a, b := p.Pins[i], p.Pins[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Revision != b.Revision {
			return a.Revision < b.Revision
		}
		return a.Digest < b.Digest
	})
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > MaxPlanBytes || len(p.Pins) > MaxPins {
		return ErrInvalid
	}
	sum := sha256.Sum256(raw)
	p.Token = hex.EncodeToString(sum[:])
	return nil
}

func Resolve(d Definition, r ResolveRequest) (Plan, error) {
	var p Plan
	if d.Validate() != nil || r.Validate() != nil || r.BlueprintID != d.ID {
		return p, ErrInvalid
	}
	// Deep copy through the closed JSON contracts, so resolution never mutates
	// the source definition or caller-provided values.
	raw, e := json.Marshal(d)
	if e != nil {
		return p, e
	}
	if e = json.Unmarshal(raw, &d); e != nil {
		return p, e
	}
	values := map[string]json.RawMessage{}
	for _, v := range d.Parameters {
		input, ok := r.Parameters[v.ID]
		if !ok {
			input = v.Default
		}
		if !scalar(input, v.Type) {
			return p, ErrInvalid
		}
		// Canonicalize scalar JSON (including insignificant whitespace).
		switch v.Type {
		case "string":
			var x string
			_ = json.Unmarshal(input, &x)
			input, _ = json.Marshal(x)
		case "integer":
			var x int64
			_ = json.Unmarshal(input, &x)
			input, _ = json.Marshal(x)
		case "boolean":
			var x bool
			_ = json.Unmarshal(input, &x)
			input, _ = json.Marshal(x)
		}
		values[v.ID] = input
	}
	for id := range r.Parameters {
		if _, ok := values[id]; !ok {
			return p, ErrInvalid
		}
	}
	resolved := map[string]ResolvedResource{}
	for _, b := range d.Resources {
		id, ok := r.Resources[b.ID]
		if !ok {
			id = b.ResourceID
		}
		if !identifier.MatchString(id) {
			return p, ErrInvalid
		}
		v := ResolvedResource{Slot: b.ID, Kind: b.Kind, ID: id}
		resolved[b.ID] = v
		p.Resources = append(p.Resources, v)
	}
	for id := range r.Resources {
		if _, ok := resolved[id]; !ok {
			return p, ErrInvalid
		}
	}
	sort.Slice(p.Resources, func(i, j int) bool { return p.Resources[i].Slot < p.Resources[j].Slot })
	// Persist canonical resolved inputs rather than alternate representations.
	r.Parameters = values
	r.Resources = map[string]string{}
	for _, v := range p.Resources {
		r.Resources[v.Slot] = v.ID
	}
	if r.Validate() != nil {
		return Plan{}, ErrInvalid
	}
	p.Request = r
	byID := map[string]ResolvedService{}
	for _, s := range d.Services {
		f := s.Definition
		key := f.ID
		f.ID = r.ID + "-" + key
		if !identifier.MatchString(f.ID) {
			return Plan{}, ErrInvalid
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(f.Settings, &fields) != nil || fields == nil {
			return Plan{}, ErrInvalid
		}
		for _, b := range s.Parameters {
			v := values[b.Parameter]
			switch b.Target {
			case "name":
				if json.Unmarshal(v, &f.Name) != nil {
					return Plan{}, ErrInvalid
				}
			case "enabled":
				if json.Unmarshal(v, &f.Enabled) != nil {
					return Plan{}, ErrInvalid
				}
			default:
				fields[b.Target[len("settings."):]] = v
			}
		}
		// Resource slots replace exact typed references only. No string
		// interpolation, secret substitution or rewriting arbitrary payload text.
		bindings := map[string]string{}
		for _, slot := range s.Resources {
			bindings[slot] = resolved[slot].ID
		}
		replace := func(id string) string {
			if v, ok := bindings[id]; ok {
				return v
			}
			return id
		}
		refs := map[string]bool{}
		for i, id := range f.ResourceRefs {
			id = replace(id)
			if refs[id] {
				return Plan{}, ErrInvalid
			}
			refs[id] = true
			f.ResourceRefs[i] = id
		}
		f.PolicyRef = replace(f.PolicyRef)
		f.RequestPipeline = replace(f.RequestPipeline)
		f.ResponsePipeline = replace(f.ResponsePipeline)
		keys := []string{}
		switch {
		case flux.IsHTTPType(f.Type):
			keys = []string{"upstream_id"}
		case f.Type == flux.CDNType:
			keys = []string{"cache_policy_id"}
			var sources []map[string]json.RawMessage
			if json.Unmarshal(fields["sources"], &sources) != nil {
				return Plan{}, ErrInvalid
			}
			for _, src := range sources {
				if e := replaceField(src, "resource_id", replace); e != nil {
					return Plan{}, e
				}
			}
			fields["sources"], e = json.Marshal(sources)
			if e != nil {
				return Plan{}, e
			}
		case flux.IsFileServiceType(f.Type):
			keys = []string{"share_id"}
		case flux.IsNetworkType(f.Type):
			keys = []string{"listener_id", "endpoint_id", "destination_policy_id"}
		}
		for _, k := range keys {
			if e := replaceField(fields, k, replace); e != nil {
				return Plan{}, e
			}
		}
		f.Settings, e = json.Marshal(fields)
		if e != nil || !validText(f.Name, 128) || !validFlux(f) {
			return Plan{}, ErrInvalid
		}
		deps := append([]string(nil), s.DependsOn...)
		sort.Strings(deps)
		byID[key] = ResolvedService{Key: key, Definition: f, DependsOn: deps}
	}
	// Stable topological order, independent of input order and map iteration.
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	seen := map[string]bool{}
	var visit func(string)
	visit = func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		s := byID[id]
		for _, dep := range s.DependsOn {
			visit(dep)
		}
		p.Services = append(p.Services, s)
	}
	for _, id := range ids {
		visit(id)
	}
	if e = p.Seal(); e != nil {
		return Plan{}, e
	}
	return p, nil
}

func replaceField(fields map[string]json.RawMessage, key string, replace func(string) string) error {
	raw, ok := fields[key]
	if !ok {
		return nil
	}
	var id string
	if json.Unmarshal(raw, &id) != nil {
		return ErrInvalid
	}
	out, e := json.Marshal(replace(id))
	if e != nil {
		return e
	}
	fields[key] = out
	return nil
}
