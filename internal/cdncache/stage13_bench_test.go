package cdncache

import (
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"testing"
	"time"
)

func BenchmarkStage13MemoryCache(b *testing.B) {
	const size = 64 << 10
	data := make([]byte, size)
	c, err := New(connectivity.CachePolicy{Mode: connectivity.CacheMemory, MaxBytes: 1 << 20, MaxObjectBytes: size, DefaultTTLSeconds: 60, MaxTTLSeconds: 120}, &Budget{}, "")
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	now := time.Now()
	key := Key{1}
	fill := c.Begin(key, size, Metadata{}, now.Add(time.Minute), now)
	if fill == nil {
		b.Fatal("reserve")
	}
	fill.Observe(data)
	if !fill.Commit(now) {
		b.Fatal("publish")
	}
	b.Run("HitRange", func(b *testing.B) {
		buf := make([]byte, 4096)
		b.SetBytes(int64(len(buf)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			h := c.Lookup(key, now)
			if h == nil {
				b.Fatal("miss")
			}
			n, err := h.ReadAt(buf, 1024)
			closeErr := h.Close()
			if err != nil || closeErr != nil || n != len(buf) {
				b.Fatal(n, err, closeErr)
			}
		}
	})
	b.Run("Miss", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if c.Lookup(Key{2}, now) != nil {
				b.Fatal("unexpected hit")
			}
		}
	})
}
