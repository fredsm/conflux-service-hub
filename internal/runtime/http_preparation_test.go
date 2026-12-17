package runtime

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

func TestHTTPPreparationDoesNotEnableCapability(t *testing.T) {
	l := NewLibrary()
	calls := 0
	if err := l.RegisterHTTPPreparation(func(_ context.Context, d flux.Definition) (int64, error) {
		calls++
		if len(d.ResourceRefs) != 1 || d.ResourceRefs[0] != "origin" {
			t.Fatal("unexpected scope")
		}
		return 3, nil
	}); err != nil {
		t.Fatal(err)
	}
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "proxy", Name: "Proxy", Type: flux.HTTPProxyType, Runtime: flux.Embedded, ResourceRefs: []string{"origin"}, Settings: json.RawMessage(`{"upstream_id":"origin"}`)}
	result, err := l.PrepareHTTP(context.Background(), d)
	if err != nil || result.UpstreamRevision != 3 || calls != 1 {
		t.Fatalf("%+v %v %d", result, err, calls)
	}
	if _, err = l.Prepare(d); err == nil {
		t.Fatal("unavailable HTTP capability prepared for activation")
	}
	for _, cap := range l.Catalog() {
		if flux.IsHTTPType(cap.ID) && cap.Available {
			t.Fatal("HTTP capability exposed prematurely")
		}
	}
	d.ResourceRefs = []string{"other"}
	if _, err = l.PrepareHTTP(context.Background(), d); err == nil || calls != 1 {
		t.Fatal("incorrect dependency reached resolver")
	}
}
