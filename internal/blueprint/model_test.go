package blueprint

import (
	"encoding/json"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

func sample() Definition {
	return Definition{APIVersion: APIVersion, ID: "example", Name: "Example",
		Parameters: []Parameter{{ID: "title", Type: "string", Required: true}, {ID: "enabled", Type: "boolean", Default: json.RawMessage("true")}},
		Resources:  []ResourceBinding{{ID: "storage", Kind: "storage"}},
		Services: []Service{
			{Definition: flux.Definition{APIVersion: "conflux/v1alpha1", ID: "one", Name: "One", Type: flux.DirectHandlerType, Runtime: flux.Embedded, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET"],"static_format":"text","static_body":"hello"}`)}, Parameters: []ParameterBinding{{Parameter: "title", Target: "name"}, {Parameter: "enabled", Target: "enabled"}}},
			{Definition: flux.Definition{APIVersion: "conflux/v1alpha1", ID: "two", Name: "Two", Type: flux.DirectHandlerType, Runtime: flux.Embedded, Settings: json.RawMessage(`{"mode":"static","methods":["GET"],"static_format":"text","static_body":"hello"}`)}, DependsOn: []string{"one"}, Resources: []string{"storage"}},
		}}
}
func TestBlueprintValidation(t *testing.T) {
	d := sample()
	if e := d.Validate(); e != nil {
		t.Fatal(e)
	}
	b, e := json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	var decoded Definition
	if e = json.Unmarshal(b, &decoded); e != nil {
		t.Fatal(e)
	}
	cases := map[string]func(*Definition){
		"cycle":                 func(d *Definition) { d.Services[0].DependsOn = []string{"two"} },
		"self":                  func(d *Definition) { d.Services[0].DependsOn = []string{"one"} },
		"missing dependency":    func(d *Definition) { d.Services[1].DependsOn = []string{"missing"} },
		"duplicate edge":        func(d *Definition) { d.Services[1].DependsOn = []string{"one", "one"} },
		"duplicate ID":          func(d *Definition) { d.Services[1].Definition.ID = "one" },
		"wrong default":         func(d *Definition) { d.Parameters[1].Default = json.RawMessage(`"true"`) },
		"required default":      func(d *Definition) { d.Parameters[0].Default = json.RawMessage(`"test"`) },
		"missing binding":       func(d *Definition) { d.Services[0].Parameters[0].Parameter = "unknown" },
		"wrong target":          func(d *Definition) { d.Services[0].Parameters[0].Target = "enabled" },
		"unknown resource":      func(d *Definition) { d.Services[1].Resources = []string{"unknown"} },
		"unknown resource kind": func(d *Definition) { d.Resources[0].Kind = "unknown" },
		"unknown flux":          func(d *Definition) { d.Services[0].Definition.Type = "unknown" },
		"external runtime":      func(d *Definition) { d.Services[0].Definition.Runtime = flux.External },
		"invalid settings": func(d *Definition) {
			d.Services[0].Definition.Settings = json.RawMessage(`{"mode":"static","password":"x"}`)
		},
		"duplicate settings": func(d *Definition) {
			d.Services[0].Definition.Settings = json.RawMessage(`{"mode":"static","mode":"static","methods":["GET"],"static_format":"text","static_body":"hello"}`)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			d := sample()
			change(&d)
			if d.Validate() == nil {
				t.Fatal("accepted invalid blueprint")
			}
		})
	}
	for _, raw := range []string{`{"id":"one","id":"two"}`, `{"unknown":true}`, `null`} {
		if json.Unmarshal([]byte(raw), &decoded) == nil {
			t.Fatal("accepted invalid document", raw)
		}
	}
	// Valid duplicate and unknown keys must be rejected independently of missing fields.
	for _, prefix := range []string{`{"id":"example",`, `{"unknown":true,`} {
		if json.Unmarshal([]byte(prefix+string(b[1:])), &decoded) == nil {
			t.Fatal("accepted duplicate or unknown field")
		}
	}
}
