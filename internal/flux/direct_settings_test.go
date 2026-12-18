package flux

import (
	"encoding/json"
	"testing"
)

func TestDirectSettings(t *testing.T) {
	d := Definition{APIVersion: "conflux/v1alpha1", ID: "local", Name: "Local", Type: DirectHandlerType, Runtime: Embedded, Settings: json.RawMessage(`{"mode":"static","methods":["GET","HEAD"],"static_format":"json","static_body":"{\"ok\":true}"}`)}
	if _, err := DirectSettingsFor(d); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"mode":"static","static_body":"x","static_format":"text","upstream_id":"origin"}`,
		`{"mode":"static","static_format":"json","static_body":"not-json"}`,
		`{"mode":"static","mode":"process","static_format":"text","static_body":"x"}`,
		`{"mode":"process","methods":["POST"]}`,
	} {
		copy := d
		copy.Settings = json.RawMessage(bad)
		if _, err := DirectSettingsFor(copy); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	copy := d
	copy.Type = TransformType
	if _, err := DirectSettingsFor(copy); err == nil {
		t.Fatal("static transform")
	}
	copy = d
	copy.SecretRefs = []string{"vault://key"}
	if _, err := DirectSettingsFor(copy); err == nil {
		t.Fatal("secret dependency")
	}
	d.Type = TransformType
	d.Settings = json.RawMessage(`{"mode":"process","methods":["POST"]}`)
	d.RequestPipeline = "map"
	if _, err := DirectSettingsFor(d); err == nil {
		t.Fatal("unpinned pipeline")
	}
	d.RequestPipelineRevision = 1
	if _, err := DirectSettingsFor(d); err != nil {
		t.Fatal(err)
	}
}
