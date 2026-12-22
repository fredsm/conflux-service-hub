package management

import (
	"net/url"
	"testing"
)

func TestStage13DiagnosticFilters(t *testing.T) {
	for _, s := range []string{"kind=trace&success=true", "kind=events&request_id=abc", "limit=1001", "limit=1&limit=2", "token=secret", "component=unknown", "kind=trace&action=apply", "flux_id=bad%20id", "after=-1"} {
		q, _ := url.ParseQuery(s)
		if _, _, ok := diagnosticFilter(q); ok {
			t.Fatalf("accepted %s", s)
		}
	}
	q, _ := url.ParseQuery("kind=trace&after=5&limit=10&action=pipeline&outcome=failed&request_id=0123456789abcdef0123456789abcdef")
	f, k, ok := diagnosticFilter(q)
	if !ok || k != "trace" || f.After != 5 || f.Limit != 10 || f.Action != "pipeline" {
		t.Fatal(f, k, ok)
	}
}

func TestStage13MaintenanceCheckpointFilter(t *testing.T) {
	q, _ := url.ParseQuery("kind=events&component=core&action=maintenance.checkpoint")
	f, k, ok := diagnosticFilter(q)
	if !ok || k != "events" || f.Action != "maintenance.checkpoint" {
		t.Fatal(f, k, ok)
	}
}
