package processing

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	MaxStructuredBytes = 256 << 10
	MaxJSONDepth       = 32
	MaxJSONNodes       = 4096
	MaxJSONMembers     = 1024
	MaxRules           = 32
	structuredScratch  = 8 << 20
)

// Parse with exact numbers, duplicate field rejection, and bounded tree size.
func parseJSON(ctx context.Context, raw []byte) (any, error) {
	if len(raw) > MaxStructuredBytes {
		return nil, ErrLimit
	}
	if !utf8.Valid(raw) {
		return nil, ErrRejected
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	nodes := 0
	var parse func(int) (any, error)
	parse = func(depth int) (any, error) {
		if err := checkContext(ctx); err != nil {
			return nil, err
		}
		nodes++
		if depth > MaxJSONDepth || nodes > MaxJSONNodes {
			return nil, ErrLimit
		}
		token, err := dec.Token()
		if err != nil {
			return nil, ErrRejected
		}
		switch token {
		case json.Delim('{'):
			m := map[string]any{}
			for dec.More() {
				if len(m) >= MaxJSONMembers {
					return nil, ErrLimit
				}
				k, err := dec.Token()
				key, ok := k.(string)
				if err != nil || !ok {
					return nil, ErrRejected
				}
				if _, ok = m[key]; ok {
					return nil, ErrRejected
				}
				v, err := parse(depth + 1)
				if err != nil {
					return nil, err
				}
				m[key] = v
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return nil, ErrRejected
			}
			return m, nil
		case json.Delim('['):
			a := []any{}
			for dec.More() {
				if len(a) >= MaxJSONMembers {
					return nil, ErrLimit
				}
				v, err := parse(depth + 1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return nil, ErrRejected
			}
			return a, nil
		default:
			if n, ok := token.(json.Number); ok {
				if _, ok = decimal(n); !ok {
					return nil, ErrRejected
				}
			}
			return token, nil
		}
	}
	v, err := parse(0)
	if err != nil {
		return nil, err
	}
	if _, err = dec.Token(); err != io.EOF {
		return nil, ErrRejected
	}
	return v, nil
}

// Bound exponent and token length before constructing exact rational values.
func decimal(n json.Number) (*big.Rat, bool) {
	s := string(n)
	if len(s) == 0 || len(s) > 128 {
		return nil, false
	}
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		e, err := strconv.Atoi(s[i+1:])
		if err != nil || e < -128 || e > 128 {
			return nil, false
		}
	}
	if !json.Valid([]byte(s)) || s[0] != '-' && (s[0] < '0' || s[0] > '9') {
		return nil, false
	}
	return new(big.Rat).SetString(s)
}

func pointer(p string) ([]string, bool) {
	if p == "" {
		return nil, true
	}
	if len(p) > 1024 || p[0] != '/' {
		return nil, false
	}
	parts := strings.Split(p[1:], "/")
	if len(parts) > MaxJSONDepth {
		return nil, false
	}
	for i, s := range parts {
		var b strings.Builder
		for j := 0; j < len(s); j++ {
			if s[j] != '~' {
				b.WriteByte(s[j])
				continue
			}
			j++
			if j >= len(s) {
				return nil, false
			}
			switch s[j] {
			case '0':
				b.WriteByte('~')
			case '1':
				b.WriteByte('/')
			default:
				return nil, false
			}
		}
		parts[i] = b.String()
	}
	return parts, true
}
func index(s string) (int, bool) {
	if s == "" || len(s) > 4 || len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, e := strconv.Atoi(s)
	return n, e == nil && n < MaxJSONMembers
}
func lookup(v any, parts []string) (any, bool) {
	for _, p := range parts {
		switch x := v.(type) {
		case map[string]any:
			var ok bool
			v, ok = x[p]
			if !ok {
				return nil, false
			}
		case []any:
			i, ok := index(p)
			if !ok || i >= len(x) {
				return nil, false
			}
			v = x[i]
		default:
			return nil, false
		}
	}
	return v, true
}
func container(next string) any {
	if _, ok := index(next); ok {
		return []any{}
	}
	return map[string]any{}
}
func assign(v any, parts []string, value any, remove bool) (any, error) {
	if len(parts) == 0 {
		if remove {
			return nil, ErrRejected
		}
		return value, nil
	}
	key := parts[0]
	switch x := v.(type) {
	case map[string]any:
		old, ok := x[key]
		if len(parts) == 1 && remove {
			if !ok {
				return nil, ErrRejected
			}
			delete(x, key)
			return x, nil
		}
		if !ok {
			if remove || len(x) >= MaxJSONMembers {
				return nil, ErrRejected
			}
			if len(parts) > 1 {
				old = container(parts[1])
			}
		}
		next, err := assign(old, parts[1:], value, remove)
		if err != nil {
			return nil, err
		}
		x[key] = next
		return x, nil
	case []any:
		i, ok := index(key)
		if !ok || i > len(x) {
			return nil, ErrRejected
		}
		if len(parts) == 1 && remove {
			if i == len(x) {
				return nil, ErrRejected
			}
			copy(x[i:], x[i+1:])
			x[len(x)-1] = nil
			return x[:len(x)-1], nil
		}
		if i == len(x) {
			if remove || len(x) >= MaxJSONMembers {
				return nil, ErrRejected
			}
			var old any
			if len(parts) > 1 {
				old = container(parts[1])
			}
			x = append(x, old)
		}
		next, err := assign(x[i], parts[1:], value, remove)
		if err != nil {
			return nil, err
		}
		x[i] = next
		return x, nil
	default:
		return nil, ErrRejected
	}
}
func clone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, v := range x {
			m[k] = clone(v)
		}
		return m
	case []any:
		a := make([]any, len(x))
		for i, v := range x {
			a[i] = clone(v)
		}
		return a
	default:
		return v
	}
}

// Estimate exact JSON encoded bytes without marshaling the whole tree; reject
// oversize and over-complex trees before the encoder allocates its output.
func encodeJSON(ctx context.Context, v any, limit int) ([]byte, error) {
	limit = min(limit, MaxStructuredBytes)
	nodes, size := 0, 0
	add := func(n int) error {
		size += n
		if size > limit {
			return ErrLimit
		}
		return nil
	}
	var measure func(any, int) error
	measure = func(v any, depth int) error {
		if err := checkContext(ctx); err != nil {
			return err
		}
		nodes++
		if nodes > MaxJSONNodes || depth > MaxJSONDepth {
			return ErrLimit
		}
		switch x := v.(type) {
		case map[string]any:
			if len(x) > MaxJSONMembers {
				return ErrLimit
			}
			if err := add(2 + max(0, len(x)-1)); err != nil {
				return err
			}
			for k, v := range x {
				b, _ := json.Marshal(k)
				if err := add(len(b) + 1); err != nil {
					return err
				}
				if err := measure(v, depth+1); err != nil {
					return err
				}
			}
		case []any:
			if len(x) > MaxJSONMembers {
				return ErrLimit
			}
			if err := add(2 + max(0, len(x)-1)); err != nil {
				return err
			}
			for _, v := range x {
				if err := measure(v, depth+1); err != nil {
					return err
				}
			}
		default:
			b, err := json.Marshal(x)
			if err != nil {
				return ErrRejected
			}
			return add(len(b))
		}
		return nil
	}
	if err := measure(v, 0); err != nil {
		return nil, err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, ErrRejected
	}
	if len(b) > limit {
		return nil, ErrLimit
	}
	return b, nil
}

type MappingRule struct {
	Action string          `json:"action"`
	From   *string         `json:"from,omitempty"`
	Path   *string         `json:"path"`
	Value  json.RawMessage `json:"value,omitempty"`
	To     string          `json:"to,omitempty"`
}
type MappingConfig struct {
	Mode  string        `json:"mode"`
	Rules []MappingRule `json:"rules"`
}

func (m *MappingConfig) valid() bool {
	if m == nil || (m.Mode != "construct" && m.Mode != "preserve") || len(m.Rules) == 0 || len(m.Rules) > MaxRules {
		return false
	}
	for _, r := range m.Rules {
		if r.Path == nil {
			return false
		}
		if _, ok := pointer(*r.Path); !ok {
			return false
		}
		if r.From != nil {
			if _, ok := pointer(*r.From); !ok {
				return false
			}
		}
		if len(r.Value) > 0 {
			if _, err := parseJSON(context.Background(), r.Value); err != nil {
				return false
			}
		}
		switch r.Action {
		case "copy":
			if r.From == nil || len(r.Value) != 0 || r.To != "" {
				return false
			}
		case "move":
			if m.Mode != "preserve" || r.From == nil || *r.From == "" || *r.Path == "" || *r.Path == *r.From || strings.HasPrefix(*r.Path, *r.From+"/") || len(r.Value) != 0 || r.To != "" {
				return false
			}
		case "remove":
			if m.Mode != "preserve" || *r.Path == "" || r.From != nil || len(r.Value) != 0 || r.To != "" {
				return false
			}
		case "set", "default":
			if r.From != nil || len(r.Value) == 0 || r.To != "" {
				return false
			}
		case "convert":
			if r.From == nil || len(r.Value) != 0 || !conversionType(r.To) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
func conversionType(s string) bool {
	return s == "string" || s == "number" || s == "integer" || s == "boolean"
}
func convertScalar(v any, to string) (any, error) {
	switch to {
	case "string":
		switch x := v.(type) {
		case string:
			return x, nil
		case bool:
			return strconv.FormatBool(x), nil
		case json.Number:
			return string(x), nil
		}
	case "number", "integer":
		var n json.Number
		switch x := v.(type) {
		case string:
			n = json.Number(x)
		case json.Number:
			n = x
		default:
			return nil, ErrRejected
		}
		r, ok := decimal(n)
		if !ok || to == "integer" && !r.IsInt() {
			return nil, ErrRejected
		}
		if to == "integer" {
			s := r.Num().String()
			if len(s) > 128 {
				return nil, ErrRejected
			}
			return json.Number(s), nil
		}
		return n, nil
	case "boolean":
		switch x := v.(type) {
		case bool:
			return x, nil
		case string:
			if x == "true" {
				return true, nil
			}
			if x == "false" {
				return false, nil
			}
		}
	}
	return nil, ErrRejected
}
func mapJSON(ctx context.Context, data []byte, m *MappingConfig, limit int) ([]byte, error) {
	original, err := parseJSON(ctx, data)
	if err != nil {
		return nil, err
	}
	var output any = map[string]any{}
	if m.Mode == "preserve" {
		output = clone(original)
	}
	for _, r := range m.Rules {
		if err := checkContext(ctx); err != nil {
			return nil, err
		}
		path, _ := pointer(*r.Path)
		var v any
		switch r.Action {
		case "remove":
			output, err = assign(output, path, nil, true)
		case "set", "default":
			if r.Action == "default" {
				if _, exists := lookup(output, path); exists {
					continue
				}
			}
			v, err = parseJSON(ctx, r.Value)
			if err == nil {
				output, err = assign(output, path, v, false)
			}
		default:
			from, _ := pointer(*r.From)
			source := original
			if r.Action == "move" {
				source = output
			}
			var ok bool
			v, ok = lookup(source, from)
			if !ok {
				return nil, ErrRejected
			}
			if r.Action == "convert" {
				v, err = convertScalar(v, r.To)
				if err != nil {
					return nil, err
				}
			} else {
				v = clone(v)
			}
			if r.Action == "move" {
				output, err = assign(output, from, nil, true)
				if err != nil {
					return nil, err
				}
			}
			output, err = assign(output, path, v, false)
		}
		if err != nil {
			return nil, err
		}
		// Check each intermediate tree before the next copy can expand it.
		b, e := encodeJSON(ctx, output, limit)
		if e != nil {
			return nil, e
		}
		clear(b)
	}
	return encodeJSON(ctx, output, limit)
}
