package processing

import (
	"context"
	"testing"
)

func BenchmarkStage13JSONMapping(b *testing.B) {
	from, to := "/input", "/output"
	p, err := Compile(Definition{APIVersion: APIVersion, ID: "benchmark", Name: "Benchmark",
		Directions: []Direction{Direct}, InputFormat: JSON, OutputFormat: JSON,
		Limits: Limits{InputBytes: 1024, IntermediateBytes: 1024, OutputBytes: 1024, DurationMillis: 1000},
		Steps:  []Step{{ID: "map", Operation: "json-map", Mapping: &MappingConfig{Mode: "construct", Rules: []MappingRule{{Action: "copy", From: &from, Path: &to}}}}}})
	if err != nil {
		b.Fatal(err)
	}
	e, err := NewEngine(DefaultMemoryBudget)
	if err != nil {
		b.Fatal(err)
	}
	payload := []byte(`{"input":42}`)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := e.Execute(context.Background(), p, Direct, payload)
		if err != nil || string(out) != `{"output":42}` {
			b.Fatalf("mapping: %s %v", out, err)
		}
	}
	b.StopTimer()
	if e.ReservedBytes() != 0 {
		b.Fatal("reservation leaked")
	}
}
