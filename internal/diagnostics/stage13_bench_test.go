package diagnostics

import (
	"fmt"
	"testing"
)

func BenchmarkStage13Journal(b *testing.B) {
	for _, limit := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprint(limit), func(b *testing.B) {
			j := New(limit)
			for i := 0; i < limit; i++ {
				j.Record("core", "fixture", "apply", true)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				j.Record("core", "fixture", "apply", true)
			}
			b.StopTimer()
			if len(j.Snapshot()) != limit {
				b.Fatal("journal retention")
			}
		})
	}
}
