package blueprint

import (
	"encoding/json"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

func TestResolveParametersAndResourceBindings(t *testing.T) {
	d := Definition{APIVersion: APIVersion, ID: "web", Name: "Web", Parameters: []Parameter{{ID: "name", Type: "string", Required: true}, {ID: "on", Type: "boolean", Default: json.RawMessage("true")}},
		Resources: []ResourceBinding{{ID: "origin", Kind: "upstream", ResourceID: "default-upstream"}},
		Services: []Service{
			{Definition: flux.Definition{APIVersion: "conflux/v1alpha1", ID: "proxy", Name: "Proxy", Type: flux.HTTPProxyType, Runtime: flux.Embedded, ResourceRefs: []string{"origin"}, Settings: json.RawMessage(`{"upstream_id":"origin"}`)}, DependsOn: []string{"hello"}, Resources: []string{"origin"}, Parameters: []ParameterBinding{{Parameter: "name", Target: "name"}, {Parameter: "on", Target: "enabled"}}},
			{Definition: flux.Definition{APIVersion: "conflux/v1alpha1", ID: "hello", Name: "Hello", Type: flux.DirectHandlerType, Runtime: flux.Embedded, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET"],"static_format":"text","static_body":"origin"}`)}},
		}}
	r := ResolveRequest{ID: "site", BlueprintID: "web", BlueprintRevision: 1, Parameters: map[string]json.RawMessage{"name": json.RawMessage(`"My proxy"`)}, Resources: map[string]string{"origin": "dev-upstream"}}
	p, e := Resolve(d, r)
	if e != nil {
		t.Fatal(e)
	}
	if len(p.Services) != 2 || p.Services[0].Key != "hello" || p.Services[1].Definition.ID != "site-proxy" || !p.Services[1].Definition.Enabled || p.Services[1].Definition.Name != "My proxy" {
		t.Fatal(p)
	}
	cfg, e := flux.HTTPSettingsFor(p.Services[1].Definition)
	if e != nil || cfg.UpstreamID != "dev-upstream" || p.Services[1].Definition.ResourceRefs[0] != "dev-upstream" {
		t.Fatal(cfg, e)
	}
	if d.Services[0].Definition.ResourceRefs[0] != "origin" || d.Services[0].Definition.ID != "proxy" {
		t.Fatal("source mutated")
	}
	q, e := Resolve(d, p.Request)
	if e != nil || q.Token != p.Token {
		t.Fatal("nondeterministic", e)
	}
	r.Parameters["name"] = json.RawMessage("42")
	if _, e = Resolve(d, r); e == nil {
		t.Fatal("incorrect type")
	}
	r.Parameters = map[string]json.RawMessage{}
	if _, e = Resolve(d, r); e == nil {
		t.Fatal("missing required value")
	}
}
