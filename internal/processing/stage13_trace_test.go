package processing

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"testing"
)

func TestStage13PipelineTrace(t *testing.T) {
	j := diagnostics.New(8)
	if err := j.ConfigureTracing(true, true); err != nil {
		t.Fatal(err)
	}
	ctx, id := j.StartTrace(context.Background())
	ctx = diagnostics.BindFlux(ctx, "test-flux", 3)
	p, err := Compile(example())
	if err != nil {
		t.Fatal(err)
	}
	e, _ := NewEngine(64)
	if _, err = e.Execute(ctx, p, Request, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Execute(ctx, p, Request, []byte("123456789")); err == nil {
		t.Fatal("limit bypass")
	}
	page := j.FilterTraces(diagnostics.Filter{Limit: 20, RequestID: id})
	if len(page.Entries) != 6 {
		t.Fatal(page)
	}
	for i, v := range page.Entries {
		if v.Stage != "pipeline" || v.Step != i%3+1 || v.Direction != "request" || v.Revision != 3 {
			t.Fatal(v)
		}
		want := "completed"
		if i == 5 {
			want = "failed"
		}
		if v.Outcome != want {
			t.Fatal(v)
		}
	}
}
