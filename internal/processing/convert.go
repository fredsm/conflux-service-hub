package processing

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type ConversionConfig struct {
	Encoding string `json:"encoding"`
	Template string `json:"template,omitempty"`
	Escape   string `json:"escape,omitempty"`
}

func (c *ConversionConfig) formats(in Format) (Format, bool) {
	if c == nil {
		return "", false
	}
	if c.Encoding == "text-template" {
		if in != JSON || len(c.Template) == 0 || len(c.Template) > 4096 || !utf8.ValidString(c.Template) || (c.Escape != "text" && c.Escape != "url-component" && c.Escape != "json-string") {
			return "", false
		}
		_, err := templateParts(c.Template)
		return Text, err == nil
	}
	if c.Template != "" || c.Escape != "" {
		return "", false
	}
	switch c.Encoding {
	case "base64-encode", "hex-encode":
		return Text, in == Bytes || in == Text || in == JSON
	case "base64-decode", "hex-decode":
		return Bytes, in == Text
	case "url-encode", "url-decode":
		return Text, in == Text
	case "json-to-text", "json-to-form":
		return Text, in == JSON
	case "form-to-json":
		return JSON, in == Text
	case "bytes-to-text":
		return Text, in == Bytes
	case "text-to-bytes":
		return Bytes, in == Text
	case "text-to-json":
		return JSON, in == Text
	}
	return "", false
}

type templatePart struct {
	literal string
	path    []string
	field   bool
}

func templateParts(s string) ([]templatePart, error) {
	var out []templatePart
	fields := 0
	for len(s) > 0 {
		i := strings.Index(s, "{{")
		if i < 0 {
			if strings.Contains(s, "}}") {
				return nil, ErrDefinition
			}
			out = append(out, templatePart{literal: s})
			break
		}
		if strings.Contains(s[:i], "}}") {
			return nil, ErrDefinition
		}
		if i > 0 {
			out = append(out, templatePart{literal: s[:i]})
		}
		s = s[i+2:]
		j := strings.Index(s, "}}")
		if j < 0 {
			return nil, ErrDefinition
		}
		p, ok := pointer(s[:j])
		if !ok || strings.Contains(s[:j], "{{") {
			return nil, ErrDefinition
		}
		fields++
		if fields > MaxRules {
			return nil, ErrDefinition
		}
		out = append(out, templatePart{path: p, field: true})
		s = s[j+2:]
	}
	return out, nil
}
func urlComponent(data []byte, limit int) ([]byte, error) {
	const digits = "0123456789ABCDEF"
	n := 0
	safe := func(b byte) bool {
		return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '.' || b == '~'
	}
	for _, b := range data {
		if safe(b) {
			n++
		} else {
			n += 3
		}
		if n > limit {
			return nil, ErrLimit
		}
	}
	out := make([]byte, 0, n)
	for _, b := range data {
		if safe(b) {
			out = append(out, b)
		} else {
			out = append(out, '%', digits[b>>4], digits[b&15])
		}
	}
	return out, nil
}
func renderTemplate(ctx context.Context, data []byte, c *ConversionConfig, limit int) ([]byte, error) {
	v, err := parseJSON(ctx, data)
	if err != nil {
		return nil, err
	}
	parts, err := templateParts(c.Template)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for _, part := range parts {
		if err := checkContext(ctx); err != nil {
			return nil, err
		}
		text := part.literal
		if part.field {
			x, ok := lookup(v, part.path)
			if !ok {
				return nil, ErrRejected
			}
			switch a := x.(type) {
			case string:
				text = a
			case json.Number:
				text = string(a)
			case bool:
				text = strconv.FormatBool(a)
			case nil:
				text = "null"
			default:
				return nil, ErrRejected
			}
			switch c.Escape {
			case "url-component":
				b, e := urlComponent([]byte(text), limit-out.Len())
				if e != nil {
					return nil, e
				}
				text = string(b)
			case "json-string":
				b, e := json.Marshal(text)
				if e != nil {
					return nil, ErrRejected
				}
				text = string(b)
			}
		}
		if len(text) > limit-out.Len() {
			return nil, ErrLimit
		}
		out.WriteString(text)
	}
	return out.Bytes(), nil
}
func formToJSON(ctx context.Context, data []byte, limit int) ([]byte, error) {
	if len(data) > MaxStructuredBytes || bytes.Count(data, []byte("&")) >= MaxJSONNodes {
		return nil, ErrLimit
	}
	values, err := url.ParseQuery(string(data))
	if err != nil {
		return nil, ErrRejected
	}
	m := map[string]any{}
	for k, vs := range values {
		if !utf8.ValidString(k) {
			return nil, ErrRejected
		}
		if len(vs) > MaxJSONMembers {
			return nil, ErrLimit
		}
		for _, v := range vs {
			if !utf8.ValidString(v) {
				return nil, ErrRejected
			}
		}
		if len(vs) == 1 {
			m[k] = vs[0]
		} else {
			a := make([]any, len(vs))
			for i, v := range vs {
				a[i] = v
			}
			m[k] = a
		}
	}
	return encodeJSON(ctx, m, limit)
}
func jsonToForm(ctx context.Context, data []byte, limit int) ([]byte, error) {
	root, err := parseJSON(ctx, data)
	if err != nil {
		return nil, err
	}
	m, ok := root.(map[string]any)
	if !ok {
		return nil, ErrRejected
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out strings.Builder
	for _, k := range keys {
		vals, ok := m[k].([]any)
		if !ok {
			vals = []any{m[k]}
		}
		for _, v := range vals {
			if err := checkContext(ctx); err != nil {
				return nil, err
			}
			var value string
			switch x := v.(type) {
			case string:
				value = x
			case bool:
				value = strconv.FormatBool(x)
			case json.Number:
				value = string(x)
			default:
				return nil, ErrRejected
			}
			keyEnc, valEnc := url.QueryEscape(k), url.QueryEscape(value)
			n := len(keyEnc) + 1 + len(valEnc)
			if out.Len() > 0 {
				n++
			}
			if n > limit-out.Len() {
				return nil, ErrLimit
			}
			if out.Len() > 0 {
				out.WriteByte('&')
			}
			out.WriteString(keyEnc)
			out.WriteByte('=')
			out.WriteString(valEnc)
		}
	}
	return []byte(out.String()), nil
}
func convertData(ctx context.Context, data []byte, c *ConversionConfig, limit int) ([]byte, error) {
	switch c.Encoding {
	case "base64-encode":
		n := base64.StdEncoding.EncodedLen(len(data))
		if n > limit {
			return nil, ErrLimit
		}
		out := make([]byte, n)
		base64.StdEncoding.Encode(out, data)
		return out, nil
	case "base64-decode":
		if bytes.ContainsAny(data, "\r\n") {
			return nil, ErrRejected
		}
		if len(data)%4 != 0 {
			return nil, ErrRejected
		}
		n := base64.StdEncoding.DecodedLen(len(data))
		if len(data) > 0 && data[len(data)-1] == '=' {
			n--
			if len(data) > 1 && data[len(data)-2] == '=' {
				n--
			}
		}
		if n > limit {
			return nil, ErrLimit
		}
		out := make([]byte, n)
		written, err := base64.StdEncoding.Strict().Decode(out, data)
		if err != nil || written != n {
			clear(out)
			return nil, ErrRejected
		}
		return out, nil
	case "hex-encode":
		n := hex.EncodedLen(len(data))
		if n > limit {
			return nil, ErrLimit
		}
		out := make([]byte, n)
		hex.Encode(out, data)
		return out, nil
	case "hex-decode":
		if len(data)%2 != 0 {
			return nil, ErrRejected
		}
		n := hex.DecodedLen(len(data))
		if n > limit {
			return nil, ErrLimit
		}
		out := make([]byte, n)
		if _, err := hex.Decode(out, data); err != nil {
			clear(out)
			return nil, ErrRejected
		}
		return out, nil
	case "url-encode":
		return urlComponent(data, limit)
	case "url-decode":
		s, err := url.PathUnescape(string(data))
		if err != nil || !utf8.ValidString(s) {
			return nil, ErrRejected
		}
		if len(s) > limit {
			return nil, ErrLimit
		}
		return []byte(s), nil
	case "bytes-to-text", "text-to-bytes", "json-to-text", "text-to-json":
		if c.Encoding == "bytes-to-text" && !utf8.Valid(data) {
			return nil, ErrRejected
		}
		if c.Encoding == "text-to-json" {
			if _, err := parseJSON(ctx, data); err != nil {
				return nil, err
			}
		}
		if len(data) > limit {
			return nil, ErrLimit
		}
		return append([]byte(nil), data...), nil
	case "json-to-form":
		return jsonToForm(ctx, data, limit)
	case "form-to-json":
		return formToJSON(ctx, data, limit)
	case "text-template":
		return renderTemplate(ctx, data, c, limit)
	}
	return nil, ErrDefinition
}
