package diagnostics

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStage13JournalRingAndFilter(t *testing.T) {
	j := New(3)
	j.Record("core", "test", "apply", true)
	j.Record("orchestrator", "token secret\n", "validate", false)
	j.Record("orchestrator", "one", "apply", true)
	j.Record("dataplane", "two", "reconcile", false)
	j.Record("secret component", "token", "apply", true)
	j.Record("core", "test", "raw secret error", false)
	p := j.FilterEvents(Filter{Limit: 1, After: 1})
	if p.OldestSequence != 2 || p.LatestSequence != 4 || !p.More || p.NextAfter != 2 || len(p.Entries) != 1 || p.Entries[0].FluxID != "" {
		t.Fatalf("page: %+v", p)
	}
	b, _ := json.Marshal(j.Snapshot())
	if strings.Contains(string(b), "secret") {
		t.Fatal("raw label leaked")
	}
	p = j.FilterEvents(Filter{After: 2, Limit: 10, Component: "dataplane"})
	if len(p.Entries) != 1 || p.Entries[0].Sequence != 4 || p.More || p.NextAfter != 4 {
		t.Fatalf("filter %+v", p)
	}
	j.Record("core", "test", "apply", true)
	if !j.FilterEvents(Filter{After: 1, Limit: 1}).HistoryLost {
		t.Fatal("eviction not reported")
	}
}
func TestStage13TraceIsolation(t *testing.T) {
	j := New(2)
	ctx := context.Background()
	if _, id := j.StartTrace(ctx); id != "" {
		t.Fatal("tracing enabled by default")
	}
	if j.ConfigureTracing(false, true) == nil {
		t.Fatal("pipeline without trace")
	}
	if err := j.ConfigureTracing(true, false); err != nil {
		t.Fatal(err)
	}
	a, id := j.StartTrace(ctx)
	_, id2 := j.StartTrace(ctx)
	if len(id) != 32 || id == id2 || PipelineTiming(a) {
		t.Fatal("invalid trace identity")
	}
	a = BindFlux(a, "test-flux", 8)
	PipelineStep(a, "request", "completed", time.Millisecond, 1)
	j.Record("core", "one", "apply", true)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < 300; k++ {
				Trace(a, "http", "completed", time.Millisecond, 200, 0)
			}
		}()
	}
	wg.Wait()
	p := j.FilterTraces(Filter{Limit: 1000, RequestID: id})
	if p.LatestSequence != 2400 || p.OldestSequence != 2400-TraceCapacity+1 || len(p.Entries) != 1000 || !p.More || len(j.Snapshot()) != 1 {
		t.Fatalf("trace history: %d %d %d", p.OldestSequence, p.LatestSequence, len(p.Entries))
	}
	if p.Entries[0].FluxID != "test-flux" || p.Entries[0].Revision != 8 || p.Entries[0].Status != 200 {
		t.Fatal("trace metadata")
	}
	Trace(a, "secret", "completed", time.Second, 200, 0)
	if j.FilterTraces(Filter{Limit: 1}).LatestSequence != 2400 {
		t.Fatal("unknown trace stage")
	}
}
func TestStage13StructuredLogging(t *testing.T) {
	old := activeLogger.Load()
	defer activeLogger.Store(old)
	var b bytes.Buffer
	if ConfigureLogging(&b, "core=warn,core=debug") == nil {
		t.Fatal("duplicate module")
	}
	if err := ConfigureLogging(&b, "core=error,dataplane=debug"); err != nil {
		t.Fatal(err)
	}
	LogLifecycle("core", "ready", true)
	LogLifecycle("dataplane", "reconcile", true)
	LogLifecycle("core", "stopped", false)
	LogLifecycle("core", "unknown raw password", false)
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("log lines %q", b.String())
	}
	var row map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &row); err != nil || row["level"] != "DEBUG" || row["module"] != "dataplane" {
		t.Fatal(row, err)
	}
	if strings.Contains(b.String(), "password") {
		t.Fatal("raw text logged")
	}
	if _, _, e := TraceOptions("yes", ""); e == nil {
		t.Fatal("invalid option")
	}
}
