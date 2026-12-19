package orchestrator

import (
	"encoding/json"
	"github.com/fredsm/conflux-service-hub/internal/workerproc"
	"strings"
	"testing"
)

func TestWorkerDiagnosticsDisabledAndRedacted(t *testing.T) {
	var m Manager
	d := m.WorkerStatus()
	if d.SupervisorConfigured || d.ExecutionAvailable || d.ResourceLimitsEnforced || d.MaxProcesses != workerproc.MaxProcesses || d.Workers == nil || d.Retries == nil {
		t.Fatal(d)
	}
	raw, e := json.Marshal(d)
	if e != nil || !strings.Contains(string(raw), `"workers":[]`) {
		t.Fatal(string(raw), e)
	}
	if got := workerStatusCode(workerproc.Status{State: workerproc.Failed, Detail: "/private/socket secret error"}); got != "process_failed" {
		t.Fatal(got)
	}
	if got := workerStatusCode(workerproc.Status{State: workerproc.Failed, Detail: "unexpected_exit"}); got != "unexpected_exit" {
		t.Fatal(got)
	}
}
