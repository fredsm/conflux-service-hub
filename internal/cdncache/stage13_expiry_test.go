package cdncache

import (
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"testing"
	"time"
)

func TestExpiryFastPathMaintainsRetentionAndPins(t *testing.T) {
	c, e := New(connectivity.CachePolicy{Mode: connectivity.CacheMemory, MaxBytes: 1024, MaxObjectBytes: 32, DefaultTTLSeconds: 1, MaxTTLSeconds: 120}, &Budget{}, "")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	now := time.Now()
	put := func(key Key, expiry time.Time, revalidate bool) {
		f := c.Begin(key, 1, Metadata{Revalidate: revalidate}, expiry, now)
		if f == nil {
			t.Fatal("begin")
		}
		f.Observe([]byte{1})
		if !f.Commit(now) {
			t.Fatal("commit")
		}
	}
	put(Key{2}, now.Add(10*time.Second), false)
	put(Key{1}, now.Add(time.Second), false)
	put(Key{3}, now.Add(2*time.Second), true)
	pin := c.Lookup(Key{1}, now)
	if pin == nil {
		t.Fatal("pin")
	}
	h := c.Lookup(Key{2}, now.Add(time.Second))
	if h == nil {
		t.Fatal("unrelated live hit")
	}
	h.Close()
	if c.Lookup(Key{1}, now.Add(time.Second)) != nil {
		t.Fatal("expired hit")
	}
	if s := c.Stats(); s.Expirations != 1 || s.Entries != 2 || s.ReservedEntries != 3 {
		t.Fatal(s)
	}
	pin.Close()
	stale := c.LookupStale(Key{3}, now.Add(2*time.Second))
	if stale == nil {
		t.Fatal("stale candidate")
	}
	// Refresh extends stale retention; the old lower bound may be early, never late.
	if !c.Refresh(stale, now.Add(3*time.Second), now.Add(2*time.Second)) {
		t.Fatal("refresh")
	}
	stale.Close()
	h = c.Lookup(Key{3}, now.Add(2500*time.Millisecond))
	if h == nil {
		t.Fatal("refreshed hit")
	}
	h.Close()
	if c.LookupStale(Key{3}, now.Add(64*time.Second)) != nil {
		t.Fatal("expired stale candidate")
	}
	if s := c.Stats(); s.Entries != 0 || s.ReservedEntries != 0 || s.Expirations != 3 {
		t.Fatal(s)
	}
	// A fresh fill after an empty cache must establish its own deadline.
	put(Key{4}, now.Add(time.Second), false)
	if c.Lookup(Key{4}, now.Add(time.Second)) != nil {
		t.Fatal("expiry after empty cache")
	}
}

func BenchmarkCacheFullLookup(b *testing.B) {
	c, e := New(connectivity.CachePolicy{Mode: connectivity.CacheMemory, MaxBytes: 1 << 20, MaxObjectBytes: 4096, DefaultTTLSeconds: 60, MaxTTLSeconds: 120}, &Budget{}, "")
	if e != nil {
		b.Fatal(e)
	}
	defer c.Close()
	now := time.Now()
	for i := 0; i < maxEntries; i++ {
		f := c.Begin(Key{byte(i)}, 1, Metadata{}, now.Add(time.Minute), now)
		if f == nil {
			b.Fatal("begin", i)
		}
		f.Observe([]byte{1})
		if !f.Commit(now) {
			b.Fatal("commit", i)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h := c.Lookup(Key{byte(i)}, now)
		if h == nil {
			b.Fatal("miss")
		}
		h.Close()
	}
}
