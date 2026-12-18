package processing

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func ptr(s string) *string { return &s }
func integer(n int) *int   { return &n }
func pipeline(in, out Format, steps ...Step) Definition {
	return Definition{APIVersion: APIVersion, ID: "mapping", Name: "Mapping", Directions: []Direction{Request, Direct}, InputFormat: in, OutputFormat: out, Limits: Limits{InputBytes: 65536, IntermediateBytes: 65536, OutputBytes: 65536, DurationMillis: 1000}, Steps: steps}
}
func run(t *testing.T, d Definition, input string) ([]byte, error) {
	t.Helper()
	// Use the same serialized definition used by schema-12 persistence.
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	d, err = Decode(raw)
	if err != nil {
		t.Fatalf("decode: %v %s", err, raw)
	}
	p, err := Compile(d)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := NewEngine(DefaultMemoryBudget)
	out, err := e.Execute(context.Background(), p, Request, []byte(input))
	if e.ReservedBytes() != 0 {
		t.Fatal("leak")
	}
	return out, err
}
func sameJSON(t *testing.T, got []byte, want string) {
	t.Helper()
	var a, b any
	if json.Unmarshal(got, &a) != nil || json.Unmarshal([]byte(want), &b) != nil || !reflect.DeepEqual(a, b) {
		t.Fatalf("got %s want %s", got, want)
	}
}
func TestJSONMapping(t *testing.T) {
	d := pipeline(JSON, JSON, Step{ID: "map", Operation: "json-map", Mapping: &MappingConfig{Mode: "construct", Rules: []MappingRule{
		{Action: "copy", From: ptr("/origin/lat"), Path: ptr("/locations/0/lat")},
		{Action: "copy", From: ptr("/origin/lon"), Path: ptr("/locations/0/lon")},
		{Action: "copy", From: ptr("/destination"), Path: ptr("/locations/1")},
		{Action: "set", Path: ptr("/costing"), Value: json.RawMessage(`"auto"`)},
		{Action: "convert", From: ptr("/id"), Path: ptr("/id"), To: "integer"},
		{Action: "set", Path: ptr("/metadata"), Value: json.RawMessage(`{"arbitrary":null,"flag":true}`)},
		{Action: "copy", From: ptr("/a~1b/~0"), Path: ptr("/escaped")},
	}}})
	out, err := run(t, d, `{"origin":{"lat":35.58,"lon":-80.81},"destination":{"lat":35.65,"lon":-80.85},"id":"9007199254740993","a/b":{"~":42}}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "9007199254740993") {
		t.Fatal("number precision")
	}
	sameJSON(t, out, `{"locations":[{"lat":35.58,"lon":-80.81},{"lat":35.65,"lon":-80.85}],"costing":"auto","id":9007199254740993,"metadata":{"arbitrary":null,"flag":true},"escaped":42}`)
	d = pipeline(JSON, JSON, Step{ID: "edit", Operation: "json-map", Mapping: &MappingConfig{Mode: "preserve", Rules: []MappingRule{
		{Action: "move", From: ptr("/old"), Path: ptr("/new")},
		{Action: "remove", Path: ptr("/list/0")},
		{Action: "default", Path: ptr("/new"), Value: json.RawMessage(`0`)},
		{Action: "default", Path: ptr("/absent"), Value: json.RawMessage(`null`)},
	}}})
	out, err = run(t, d, `{"old":17,"list":[1,2]}`)
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, out, `{"new":17,"list":[2],"absent":null}`)
}
func TestValidationAndConditions(t *testing.T) {
	d := pipeline(JSON, JSON,
		Step{ID: "validate", Operation: "json-validate", Validation: &ValidationConfig{Rules: []ValidationRule{
			{Path: ptr("/id"), Required: true, Type: "integer", Min: json.RawMessage(`9007199254740993`)},
			{Path: ptr("/name"), Required: true, Type: "string", MinLength: integer(2), MaxLength: integer(8)},
			{Path: ptr("/mode"), Type: "string", Enum: []json.RawMessage{json.RawMessage(`"auto"`), json.RawMessage(`"walk"`)}},
		}}},
		Step{ID: "conditional", Operation: "json-map", When: &Condition{Path: ptr("/mode"), Operator: "eq", Value: json.RawMessage(`"walk"`)}, Mapping: &MappingConfig{Mode: "preserve", Rules: []MappingRule{{Action: "set", Path: ptr("/walking"), Value: json.RawMessage(`true`)}}}})
	out, err := run(t, d, `{"id":9007199254740993,"name":"\u4e2d\u6587","mode":"walk"}`)
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, out, `{"id":9007199254740993,"name":"\u4e2d\u6587","mode":"walk","walking":true}`)
	out, err = run(t, d, `{"id":9007199254740993,"name":"Fred","mode":"auto"}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "walking") {
		t.Fatal("conditional not skipped")
	}
	for _, bad := range []string{`{"id":9007199254740992,"name":"Fred"}`, `{"id":9007199254740993,"name":"x"}`, `{"id":9007199254740993,"id":9007199254740994,"name":"Fred"}`, `{"id":1e999999,"name":"Fred"}`, `{"name":"Fred"}`} {
		if _, err = run(t, d, bad); !errors.Is(err, ErrRejected) {
			t.Fatalf("%s: %v", bad, err)
		}
	}
}
func conversion(id, encoding string) Step {
	return Step{ID: id, Operation: "convert", Conversion: &ConversionConfig{Encoding: encoding}}
}
func TestConversions(t *testing.T) {
	for _, pair := range [][2]string{{"base64-encode", "base64-decode"}, {"hex-encode", "hex-decode"}} {
		d := pipeline(Bytes, Bytes, conversion("encode", pair[0]), conversion("decode", pair[1]))
		for _, in := range []string{"", "a", "ab", "abc", "abcdef", "\x00\xff"} {
			out, err := run(t, d, in)
			if err != nil || string(out) != in {
				t.Fatalf("%s %q: %q %v", pair, in, out, err)
			}
		}
	}
	d := pipeline(Text, Text, conversion("encode", "url-encode"))
	out, err := run(t, d, "a b/+?")
	if err != nil || string(out) != "a%20b%2F%2B%3F" {
		t.Fatalf("%q %v", out, err)
	}
	d = pipeline(Text, Text, conversion("encode", "url-encode"), conversion("decode", "url-decode"))
	out, err = run(t, d, "hello + / \u4e16\u754c")
	if err != nil || string(out) != "hello + / \u4e16\u754c" {
		t.Fatalf("%q %v", out, err)
	}
	d = pipeline(JSON, Text, conversion("form", "json-to-form"))
	out, err = run(t, d, `{"q":"a b","id":42,"multi":["x","y"]}`)
	if err != nil || string(out) != "id=42&multi=x&multi=y&q=a+b" {
		t.Fatalf("%q %v", out, err)
	}
	d = pipeline(Text, JSON, conversion("parse", "form-to-json"))
	out, err = run(t, d, "id=42&multi=x&multi=y&q=a+b")
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, out, `{"id":"42","multi":["x","y"],"q":"a b"}`)
	d = pipeline(JSON, Text, Step{ID: "template", Operation: "convert", Conversion: &ConversionConfig{Encoding: "text-template", Template: "query={{/q}}", Escape: "url-component"}})
	out, err = run(t, d, `{"q":"a b/?"}`)
	if err != nil || string(out) != "query=a%20b%2F%3F" {
		t.Fatalf("%q %v", out, err)
	}
	for _, test := range []struct {
		enc, in string
		out     Format
	}{{"base64-decode", "a===", Bytes}, {"base64-decode", "YQ==\n", Bytes}, {"hex-decode", "xz", Bytes}, {"url-decode", "%GG", Text}, {"form-to-json", "x=%GG", JSON}} {
		if _, err = run(t, pipeline(Text, test.out, conversion("decode", test.enc)), test.in); !errors.Is(err, ErrRejected) {
			t.Fatalf("%s: %v", test.enc, err)
		}
	}
}
func TestExpansionAndConfigBounds(t *testing.T) {
	d := pipeline(Bytes, Text, conversion("hex", "hex-encode"))
	d.Limits.IntermediateBytes = 8
	d.Limits.OutputBytes = 8
	if _, err := run(t, d, "12345"); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	d = pipeline(JSON, JSON, Step{ID: "map", Operation: "json-map", Mapping: &MappingConfig{Mode: "construct", Rules: []MappingRule{
		{Action: "copy", From: ptr("/a"), Path: ptr("/a")}, {Action: "copy", From: ptr("/a"), Path: ptr("/b")},
	}}})
	d.Limits.IntermediateBytes = 64
	if _, err := run(t, d, `{"a":"`+strings.Repeat("x", 40)+`"}`); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	d = pipeline(JSON, JSON, Step{ID: "validate", Operation: "json-validate", Validation: &ValidationConfig{Rules: []ValidationRule{{Path: ptr(""), Required: true}}}})
	if _, err := run(t, d, strings.Repeat("[", 40)+"0"+strings.Repeat("]", 40)); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	d = pipeline(JSON, Text, conversion("hex", "hex-encode"))
	d.Steps[0].When = &Condition{Path: ptr("/x"), Operator: "exists"}
	if _, err := Compile(d); !errors.Is(err, ErrDefinition) {
		t.Fatal(err)
	}
	d = pipeline(JSON, JSON, Step{ID: "map", Operation: "json-map", Mapping: &MappingConfig{Mode: "construct", Rules: []MappingRule{{Action: "set", Path: ptr("/bad~2"), Value: json.RawMessage(`1`)}}}})
	if _, err := Compile(d); !errors.Is(err, ErrDefinition) {
		t.Fatal(err)
	}
}

func TestStrictMappingConfigAndDetachment(t *testing.T) {
	d := pipeline(JSON, JSON, Step{ID: "map", Operation: "json-map", Mapping: &MappingConfig{Mode: "construct", Rules: []MappingRule{{Action: "set", Path: ptr(""), Value: json.RawMessage(`{"key":null}`)}}}})
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(string(raw), `"path":""`, `"path":"","path":"/other"`, 1),
		strings.Replace(string(raw), `"path":""`, `"unexpected":""`, 1),
		strings.Replace(string(raw), `"path":""`, `"path":null`, 1),
		strings.Replace(string(raw), `"path":"",`, "", 1),
		strings.Replace(string(raw), `{"key":null}`, `{"key":null,"key":1}`, 1),
	} {
		if _, err := Decode([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	p, err := Compile(d)
	if err != nil {
		t.Fatal(err)
	}
	*d.Steps[0].Mapping.Rules[0].Path = "/modified"
	d.Steps[0].Mapping.Rules[0].Value[2] = 'X'
	e, _ := NewEngine(DefaultMemoryBudget)
	out, err := e.Execute(context.Background(), p, Request, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, out, `{"key":null}`)
}
