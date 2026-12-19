package flux

import (
	"encoding/json"
	"testing"
)

func TestWorkerStaticExecutionContract(t *testing.T) {
	d := Definition{APIVersion: "conflux/v1alpha1", ID: "static", Name: "Static", Type: DirectHandlerType, Runtime: DedicatedWorker, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET"],"static_format":"text","static_body":"ok"}`)}
	if s, e := WorkerStaticSettings(d); e != nil || s.StaticBody != "ok" {
		t.Fatal(s, e)
	}
	for _, mutate := range []func(*Definition){
		func(d *Definition) { d.Runtime = Embedded },
		func(d *Definition) { d.Type = HTTPProxyType },
		func(d *Definition) { d.Type = APIRelayType },
		func(d *Definition) { d.Type = TransformType },
		func(d *Definition) { d.Type = CDNType },
		func(d *Definition) { d.Type = FileServiceType },
		func(d *Definition) { d.Type = WebDAVType },
		func(d *Definition) { d.Type = SFTPType },
		func(d *Definition) { d.PolicyRef = "policy" },
		func(d *Definition) { d.RequestPipeline = "pipeline"; d.RequestPipelineRevision = 1 },
		func(d *Definition) { d.ResourceRefs = []string{"upstream"} },
		func(d *Definition) { d.SecretRefs = []string{"vault://token"} },
		func(d *Definition) { d.ResponsePipeline = "pipeline"; d.ResponsePipelineRevision = 1 },
	} {
		candidate := d
		mutate(&candidate)
		if _, e := WorkerStaticSettings(candidate); e == nil {
			t.Fatal("unsupported worker accepted", candidate)
		}
	}
}
