package flux

import (
	"encoding/json"
	"testing"
)

func TestHTTPSettings(t *testing.T) {
	d := Definition{APIVersion: "conflux/v1alpha1", ID: "map", Name: "Map", Type: HTTPProxyType, Runtime: Embedded, ResourceRefs: []string{"origin"}}
	d.Settings = json.RawMessage(`{"upstream_id":"origin"}`)
	s, err := HTTPSettingsFor(d)
	if err != nil || s.MaxRequestBytes != 1<<20 || s.PathMode != "preserve" || s.MaxConcurrentRequests != 16 {
		t.Fatalf("%+v %v", s, err)
	}
	for _, raw := range []string{
		`{"upstream_id":"other"}`, `{"upstream_id":"origin","upstream_id":"origin"}`,
		`{"upstream_id":"origin","password":"secret"}`, `{"upstream_id":"origin","Methods":["GET"]}`,
		`{"upstream_id":"origin","methods":["CONNECT"]}`, `{"upstream_id":"origin","path_mode":"fixed","upstream_path":"/../bad"}`,
		`{"upstream_id":"origin","request_header_allowlist":["Authorization"]}`,
		`{"upstream_id":"origin","response_header_allowlist":["X-A","x-a"]}`,
		`{"upstream_id":"origin","max_request_bytes":null}`, `{"upstream_id":"origin","max_concurrent_requests":65}`,
		`{"upstream_id":"origin","auth_mode":"bearer","auth_ref":"vault://key"}`,
	} {
		d.Settings = json.RawMessage(raw)
		if _, err := HTTPSettingsFor(d); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	d.Type = APIRelayType
	d.Settings = json.RawMessage(`{"upstream_id":"origin","methods":["POST"],"upstream_path":"/route","auth_mode":"bearer","auth_ref":"vault://key"}`)
	d.SecretRefs = []string{"vault://key"}
	s, err = HTTPSettingsFor(d)
	if err != nil || s.PathMode != "fixed" || s.QueryMode != "none" {
		t.Fatalf("%+v %v", s, err)
	}
	for _, raw := range []string{
		`{"upstream_id":"origin","methods":["POST"],"upstream_path":"/route","auth_mode":"api-key","auth_ref":"vault://key","auth_header":"Host"}`,
		`{"upstream_id":"origin","methods":["POST"],"upstream_path":"/route","auth_mode":"api-key","auth_ref":"vault://key","auth_header":"X-Forwarded-For"}`,
		`{"upstream_id":"origin","methods":["POST"],"upstream_path":"/route","auth_mode":"api-key","auth_ref":"vault://key","auth_header":"X-Private-Key","response_header_allowlist":["x-private-key"]}`,
	} {
		d.Settings = json.RawMessage(raw)
		if _, err := HTTPSettingsFor(d); err == nil {
			t.Fatal("unsafe credential header accepted")
		}
	}
	d.Settings = json.RawMessage(`{"upstream_id":"origin","methods":["POST"],"upstream_path":"/route","auth_mode":"bearer","auth_ref":"vault://key"}`)
	d.RequestPipeline = "pending"
	if _, err := HTTPSettingsFor(d); err == nil {
		t.Fatal("unsupported pipeline admitted")
	}
}
