package flux

import (
	"encoding/json"
	"testing"
)

func TestWorkerPlacementContracts(t *testing.T) {
	base := Definition{APIVersion: "conflux/v1alpha1", ID: "demo", Name: "Demo", Type: DirectHandlerType, Runtime: SharedWorker, Settings: json.RawMessage(`{"mode":"static","methods":["GET"],"static_format":"json","static_body":"{}"}`)}
	if base.Validate() != nil || base.ValidatePlacement() == nil {
		t.Fatal("legacy unassigned shared record must be readable, not valid for new placement")
	}
	base.WorkerGroup = "group"
	base.WorkerGroupRevision = 1
	metadata, e := DraftSettingsDefinition(base)
	if e != nil || metadata.Runtime != Embedded || metadata.WorkerGroup != "" || metadata.WorkerGroupRevision != 0 || base.Runtime != SharedWorker {
		t.Fatal(metadata, e)
	}
	if ValidateManagedSettings(base) != nil {
		t.Fatal("valid worker draft rejected")
	}
	if _, e = DirectSettingsFor(base); e == nil {
		t.Fatal("worker definition treated as executable embedded settings")
	}
	for _, kind := range []string{FileServiceType, SFTPType, WebDAVType, "unknown"} {
		d := base
		d.Type = kind
		if d.ValidatePlacement() == nil {
			t.Fatalf("unsupported worker type %s", kind)
		}
	}
	for _, mode := range []Runtime{Embedded, DedicatedWorker, External} {
		d := base
		d.Runtime = mode
		if d.Validate() == nil {
			t.Fatalf("group attached to %s", mode)
		}
	}
	d := base
	d.Runtime = DedicatedWorker
	d.WorkerGroup = ""
	d.WorkerGroupRevision = 0
	if d.ValidatePlacement() != nil {
		t.Fatal("dedicated placement rejected")
	}
	g := WorkerGroup{ID: "group", Name: "Group", MaxFluxes: 4, MemoryBytes: 128 << 20, CPUQuotaPercent: 200}
	if g.Validate() != nil {
		t.Fatal("valid group rejected")
	}
	for _, bad := range []WorkerGroup{{ID: "../x", Name: "Group", MaxFluxes: 1}, {ID: "group", Name: " ", MaxFluxes: 1}, {ID: "group", Name: "Group", MaxFluxes: 65}, {ID: "group", Name: "Group", MaxFluxes: 1, MemoryBytes: 1}, {ID: "group", Name: "Group", MaxFluxes: 1, CPUQuotaPercent: 6401}} {
		if bad.Validate() == nil {
			t.Fatal("invalid group accepted", bad)
		}
	}
}
