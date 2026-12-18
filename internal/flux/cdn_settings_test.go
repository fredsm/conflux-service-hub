package flux

import (
	"encoding/json"
	"testing"
)

func cdnTestDefinition(raw string) Definition {
	return Definition{APIVersion: "conflux/v1alpha1", ID: "maps", Name: "Maps", Type: CDNType, Runtime: Embedded,
		ResourceRefs: []string{"root", "origin", "cache"}, SecretRefs: []string{"vault://key"}, Settings: json.RawMessage(raw)}
}

func TestCDNSettings(t *testing.T) {
	d := cdnTestDefinition(`{"sources":[{"kind":"local","resource_id":"root","prefix":"world"},{"kind":"remote","resource_id":"origin","auth_mode":"bearer","auth_ref":"vault://key"}],"fallback_on_not_found":true,"cache_policy_id":"cache","max_response_bytes":1099511627776}`)
	s, err := CDNSettingsFor(d)
	if err != nil || len(s.Sources) != 2 || !s.RangeRequests || s.MaxResponseBytes != 1<<40 {
		t.Fatalf("%+v %v", s, err)
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	d.Settings = b
	if _, err = CDNSettingsFor(d); err != nil {
		t.Fatalf("canonical round trip: %v", err)
	}
	if err = ValidateManagedSettings(d); err != nil {
		t.Fatal(err)
	}
	d.ResourceRefs = append(d.ResourceRefs, "root")
	if _, err = CDNSettingsFor(d); err == nil {
		t.Fatal("duplicate resource ref accepted")
	}
	d.ResourceRefs = d.ResourceRefs[:3]
	d.RequestPipeline = "pipeline"
	if _, err = CDNSettingsFor(d); err == nil {
		t.Fatal("pipeline attached")
	}
}

func TestCDNRejectsMalformedSettings(t *testing.T) {
	for _, raw := range []string{
		`{"sources":null}`,
		`{"sources":[{"kind":"local","resource_id":"root","prefix":"../etc"}]}`,
		`{"sources":[{"kind":"local","resource_id":"root","kind":"mounted"}]}`,
		`{"sources":[{"kind":"local","resource_id":"root","url":"https://bad"}]}`,
		`{"sources":[{"kind":"local","resource_id":"root","auth_ref":"vault://key"}]}`,
		`{"sources":[{"kind":"local","resource_id":"root"}],"range_requests":null}`,
		`{"sources":[{"kind":"local","resource_id":"root"}],"max_response_bytes":0}`,
		`{"sources":[{"kind":"local","resource_id":"root"}],"SOURCES":[]}`,
		`{"sources":[{"kind":"local","resource_id":"root"}],"fallback_on_not_found":true}`,
	} {
		d := cdnTestDefinition(raw)
		d.ResourceRefs = []string{"root"}
		d.SecretRefs = nil
		if _, err := CDNSettingsFor(d); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestCDNObjectMapping(t *testing.T) {
	s := CDNSource{Prefix: "archive/2026"}
	for _, c := range [][3]string{{"/maps", "/maps/usa/nc.pmtiles", "archive/2026/usa/nc.pmtiles"}, {"/", "/world.pmtiles", "archive/2026/world.pmtiles"}} {
		got, err := s.ObjectPath(c[0], c[1])
		if err != nil || got != c[2] {
			t.Fatalf("%q %v", got, err)
		}
	}
	for _, p := range []string{"/maps", "/maps/", "/maps-other/file", "/maps/../secret", "/maps/%2e%2e/secret"} {
		if _, err := s.ObjectPath("/maps", p); err == nil {
			t.Fatalf("mapped %q", p)
		}
	}
}
