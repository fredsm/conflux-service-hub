package store

import (
	"context"
	"path/filepath"
	"testing"
)

func BenchmarkStage13SQLite(b *testing.B) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(b.TempDir(), "conflux.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	if _, err = s.db.ExecContext(ctx, "INSERT INTO platform_settings VALUES ('benchmark','0')"); err != nil {
		b.Fatal(err)
	}
	b.Run("ReadParallel", func(b *testing.B) {
		before := s.db.Stats()
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				var value string
				if e := s.db.QueryRowContext(ctx, "SELECT value FROM platform_settings WHERE key='benchmark'").Scan(&value); e != nil || value != "0" {
					b.Errorf("query %q %v", value, e)
					return
				}
			}
		})
		b.StopTimer()
		after := s.db.Stats()
		b.ReportMetric(float64(after.WaitCount-before.WaitCount)/float64(b.N), "db-waits/op")
		b.ReportMetric(float64((after.WaitDuration-before.WaitDuration).Nanoseconds())/float64(b.N), "db-wait-ns/op")
	})
	b.Run("DurableWrite", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, e := s.db.ExecContext(ctx, "UPDATE platform_settings SET value=? WHERE key='benchmark'", i%2); e != nil {
				b.Fatal(e)
			}
		}
	})
}
