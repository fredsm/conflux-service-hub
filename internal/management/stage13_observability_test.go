package management

import (
	"encoding/json"
	"github.com/fredsm/conflux-service-hub/internal/dataplane"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"strings"
	"testing"
)

func TestStage13ObservabilityAggregation(t *testing.T) {
	d := dataplane.Diagnostics{ProtectedAddresses: []string{"private-address"}, Listeners: []dataplane.ListenerDiagnostics{
		{Status: dataplane.Status{ID: "private-listener", Address: "private-ip", DesiredEnabled: true, DesiredRevision: 2, ObservedRevision: 2, State: "running"}, Counters: dataplane.ListenerCounters{Requests: 10, AuthenticationDenied: 1, TCPBytesToClient: 3}},
		{Status: dataplane.Status{DesiredEnabled: true, DesiredRevision: 2, ObservedRevision: 1, State: "running"}, Counters: dataplane.ListenerCounters{Requests: 5, PolicyDenied: 2, TCPBytesToDestination: 4}},
		{Status: dataplane.Status{DesiredEnabled: false}},
	}}
	s := summarizeListeners(d)
	if s.Services.Total != 3 || s.Services.Ready != 1 || s.Services.Degraded != 1 || s.Requests != 15 || s.Denied != 3 || s.TCPBytes != 7 {
		t.Fatal(s)
	}
	raw, e := json.Marshal(s)
	if e != nil || strings.Contains(string(raw), "private-") {
		t.Fatal("leaked identifiers", e, string(raw))
	}
	fs := summarizeFluxes([]orchestrator.View{{Enabled: true, DesiredRevision: 2, Observed: runtime.Status{State: flux.Running, Revision: 1}}, {Enabled: true, DesiredRevision: 2, Observed: runtime.Status{State: flux.Running, Revision: 2}}, {Enabled: false}})
	if fs.Total != 3 || fs.Degraded != 1 || fs.Ready != 1 {
		t.Fatal(fs)
	}
	for _, v := range []struct {
		states map[string]string
		want   string
	}{
		{map[string]string{"a": "ready", "b": "disabled"}, "ready"},
		{map[string]string{"a": "unknown", "b": "disabled"}, "unknown"},
		{map[string]string{"a": "unknown", "b": "degraded"}, "degraded"},
		{map[string]string{"a": "degraded", "b": "unavailable"}, "unavailable"},
	} {
		if got := overallHealth(v.states); got != v.want {
			t.Fatal(got, v.want)
		}
	}
}
