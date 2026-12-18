package processing

import (
	"context"
	"encoding/json"
	"unicode/utf8"
)

type ValidationRule struct {
	Path      *string           `json:"path"`
	Required  bool              `json:"required,omitempty"`
	Type      string            `json:"type,omitempty"`
	Min       json.RawMessage   `json:"min,omitempty"`
	Max       json.RawMessage   `json:"max,omitempty"`
	MinLength *int              `json:"min_length,omitempty"`
	MaxLength *int              `json:"max_length,omitempty"`
	Enum      []json.RawMessage `json:"enum,omitempty"`
}
type ValidationConfig struct {
	Rules []ValidationRule `json:"rules"`
}
type Condition struct {
	Path     *string         `json:"path"`
	Operator string          `json:"operator"`
	Value    json.RawMessage `json:"value,omitempty"`
}

func jsonType(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number:
		return "number"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	}
	return ""
}
func numberLiteral(raw []byte) (json.Number, bool) {
	v, err := parseJSON(context.Background(), raw)
	n, ok := v.(json.Number)
	return n, err == nil && ok
}
func (v *ValidationConfig) valid() bool {
	if v == nil || len(v.Rules) == 0 || len(v.Rules) > MaxRules {
		return false
	}
	for _, r := range v.Rules {
		if r.Path == nil {
			return false
		}
		if _, ok := pointer(*r.Path); !ok {
			return false
		}
		switch r.Type {
		case "", "null", "string", "boolean", "number", "integer", "object", "array":
		default:
			return false
		}
		if !r.Required && r.Type == "" && len(r.Enum) == 0 && len(r.Min) == 0 && len(r.Max) == 0 && r.MinLength == nil && r.MaxLength == nil {
			return false
		}
		if len(r.Min) > 0 {
			if _, ok := numberLiteral(r.Min); !ok {
				return false
			}
		}
		if len(r.Max) > 0 {
			if _, ok := numberLiteral(r.Max); !ok {
				return false
			}
		}
		if len(r.Min) > 0 && len(r.Max) > 0 {
			a, _ := numberLiteral(r.Min)
			b, _ := numberLiteral(r.Max)
			x, _ := decimal(a)
			y, _ := decimal(b)
			if x.Cmp(y) > 0 {
				return false
			}
		}
		for _, l := range []*int{r.MinLength, r.MaxLength} {
			if l != nil && (*l < 0 || *l > MaxStructuredBytes) {
				return false
			}
		}
		if r.MinLength != nil && r.MaxLength != nil && *r.MinLength > *r.MaxLength {
			return false
		}
		if len(r.Enum) > MaxRules {
			return false
		}
		for _, raw := range r.Enum {
			if _, err := parseJSON(context.Background(), raw); err != nil {
				return false
			}
		}
	}
	return true
}
func equalJSON(a, b any) bool {
	if jsonType(a) != jsonType(b) {
		return false
	}
	switch x := a.(type) {
	case nil:
		return true
	case string:
		return x == b.(string)
	case bool:
		return x == b.(bool)
	case json.Number:
		y, _ := decimal(x)
		z, _ := decimal(b.(json.Number))
		return y.Cmp(z) == 0
	case []any:
		y := b.([]any)
		if len(x) != len(y) {
			return false
		}
		for i, v := range x {
			if !equalJSON(v, y[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		y := b.(map[string]any)
		if len(x) != len(y) {
			return false
		}
		for k, v := range x {
			w, ok := y[k]
			if !ok || !equalJSON(v, w) {
				return false
			}
		}
		return true
	}
	return false
}
func validateJSON(ctx context.Context, data []byte, c *ValidationConfig) error {
	root, err := parseJSON(ctx, data)
	if err != nil {
		return err
	}
	for _, r := range c.Rules {
		if err := checkContext(ctx); err != nil {
			return err
		}
		path, _ := pointer(*r.Path)
		v, ok := lookup(root, path)
		if !ok {
			if r.Required {
				return ErrRejected
			}
			continue
		}
		if r.Type == "integer" {
			n, ok := v.(json.Number)
			if !ok {
				return ErrRejected
			}
			z, _ := decimal(n)
			if !z.IsInt() {
				return ErrRejected
			}
		} else if r.Type != "" && r.Type != jsonType(v) {
			return ErrRejected
		}
		if len(r.Min) > 0 || len(r.Max) > 0 {
			n, ok := v.(json.Number)
			if !ok {
				return ErrRejected
			}
			x, _ := decimal(n)
			if len(r.Min) > 0 {
				n, _ := numberLiteral(r.Min)
				y, _ := decimal(n)
				if x.Cmp(y) < 0 {
					return ErrRejected
				}
			}
			if len(r.Max) > 0 {
				n, _ := numberLiteral(r.Max)
				y, _ := decimal(n)
				if x.Cmp(y) > 0 {
					return ErrRejected
				}
			}
		}
		if r.MinLength != nil || r.MaxLength != nil {
			var l int
			switch x := v.(type) {
			case string:
				l = utf8.RuneCountInString(x)
			case []any:
				l = len(x)
			case map[string]any:
				l = len(x)
			default:
				return ErrRejected
			}
			if r.MinLength != nil && l < *r.MinLength || r.MaxLength != nil && l > *r.MaxLength {
				return ErrRejected
			}
		}
		if len(r.Enum) > 0 {
			match := false
			for _, raw := range r.Enum {
				if err := checkContext(ctx); err != nil {
					return err
				}
				item, err := parseJSON(ctx, raw)
				if err != nil {
					return err
				}
				if equalJSON(item, v) {
					match = true
					break
				}
			}
			if !match {
				return ErrRejected
			}
		}
	}
	return nil
}
func (c *Condition) valid() bool {
	if c == nil {
		return true
	}
	if c.Path == nil {
		return false
	}
	if _, ok := pointer(*c.Path); !ok {
		return false
	}
	switch c.Operator {
	case "exists", "not-exists":
		return len(c.Value) == 0
	case "eq", "ne":
		_, err := parseJSON(context.Background(), c.Value)
		return err == nil
	case "lt", "lte", "gt", "gte":
		_, ok := numberLiteral(c.Value)
		return ok
	}
	return false
}
func conditionMatches(ctx context.Context, data []byte, c *Condition) (bool, error) {
	root, err := parseJSON(ctx, data)
	if err != nil {
		return false, err
	}
	p, _ := pointer(*c.Path)
	v, ok := lookup(root, p)
	switch c.Operator {
	case "exists":
		return ok, nil
	case "not-exists":
		return !ok, nil
	}
	if !ok {
		return false, nil
	}
	w, err := parseJSON(ctx, c.Value)
	if err != nil {
		return false, err
	}
	switch c.Operator {
	case "eq":
		return equalJSON(v, w), nil
	case "ne":
		return !equalJSON(v, w), nil
	}
	n, ok := v.(json.Number)
	if !ok {
		return false, ErrRejected
	}
	a, _ := decimal(n)
	b, _ := decimal(w.(json.Number))
	cmp := a.Cmp(b)
	switch c.Operator {
	case "lt":
		return cmp < 0, nil
	case "lte":
		return cmp <= 0, nil
	case "gt":
		return cmp > 0, nil
	case "gte":
		return cmp >= 0, nil
	}
	return false, ErrDefinition
}
