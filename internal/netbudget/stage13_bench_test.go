package netbudget

import "testing"

func BenchmarkStage13NetworkBudget(b *testing.B) {
	p := New(DefaultLimits())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		release, ok := p.Reserve(Stream, StreamBufferBytes)
		if !ok {
			b.Fatal("reserve")
		}
		release()
	}
	b.StopTimer()
	s := p.Snapshot()
	if s.ActiveSessions != 0 || s.ReservedBufferBytes != 0 {
		b.Fatal("budget leaked")
	}
}
