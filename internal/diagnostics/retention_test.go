package diagnostics

import (
	"context"
	"testing"
	"time"
)

func TestConfiguredRetention(t *testing.T) {
	j := New(5)
	for range 5 {
		j.Record("core", "", "ready", true)
	}
	if err := j.ConfigureRetention(2, 3); err != nil {
		t.Fatal(err)
	}
	j.Record("core", "", "maintenance.checkpoint", true)
	rows := j.Snapshot()
	if len(rows) != 2 || rows[0].Sequence != 5 || rows[1].Sequence != 6 {
		t.Fatalf("%+v", rows)
	}
	if err := j.ConfigureTracing(true, false); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		ctx, _ := j.StartTrace(context.Background())
		Trace(ctx, "http", "completed", time.Millisecond, 200, 0)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.traces.rows) != 3 || j.traces.at(0).Sequence != 3 {
		t.Fatal("trace retention not applied")
	}
}
