package cdncache

import (
	"io"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

func testPolicy(mode string) connectivity.CachePolicy {
	return connectivity.CachePolicy{Mode: mode, MaxBytes: 8, MaxObjectBytes: 8, DefaultTTLSeconds: 1, MaxTTLSeconds: 2}
}
func exerciseCache(t *testing.T, mode string) {
	t.Helper()
	budget := &Budget{}
	c, err := New(testPolicy(mode), budget, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Probe(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	now := time.Now()
	expires := now.Add(time.Second)
	a, b := Key{1}, Key{2}
	fill := c.Begin(a, 8, Metadata{ContentType: "text/plain"}, expires, now)
	if fill == nil {
		t.Fatal("reserve")
	}
	if c.Begin(a, 8, Metadata{}, expires, now) != nil || c.Lookup(a, now) != nil {
		t.Fatal("duplicate or premature publication")
	}
	fill.Observe([]byte("1234"))
	if fill.Commit(now) {
		t.Fatal("short fill published")
	}
	if budget.entries != 0 {
		t.Fatal("short fill reservation retained")
	}
	fill = c.Begin(a, 8, Metadata{ContentType: "text/plain"}, expires, now)
	if fill == nil {
		t.Fatal("reserve after abort")
	}
	fill.Observe([]byte("01234567"))
	if !fill.Commit(now) {
		t.Fatal("commit")
	}
	h := c.Lookup(a, now)
	if h == nil {
		t.Fatal("missing cached object")
	}
	if c.Begin(b, 8, Metadata{}, expires, now) != nil {
		t.Fatal("evicted pinned bytes to exceed quota")
	}
	data, err := io.ReadAll(io.NewSectionReader(h, 0, h.Size()))
	if err != nil || string(data) != "01234567" || h.Metadata().ContentType != "text/plain" {
		t.Fatalf("%q %v", data, err)
	}
	if c.Lookup(a, expires) != nil {
		t.Fatal("stale hit")
	}
	if budget.entries != 1 {
		t.Fatal("expired pinned entry released")
	}
	_ = h.Close()
	if budget.entries != 0 {
		t.Fatal("released reader retained budget")
	}
	fill = c.Begin(b, 8, Metadata{}, expires, now)
	if fill == nil {
		t.Fatal("reserve after eviction")
	}
	fill.Observe([]byte("overflow!"))
	if fill.Commit(now) || budget.entries != 0 {
		t.Fatal("overflow published or leaked")
	}
	fill = c.Begin(a, 4, Metadata{}, expires, now)
	fill.Observe([]byte("abcd"))
	if !fill.Commit(now) {
		t.Fatal("fill")
	}
	fill = c.Begin(b, 8, Metadata{}, expires, now)
	if fill == nil || c.Lookup(a, now) != nil {
		t.Fatal("LRU eviction")
	}
	c.Close()
	fill.Abort()
	if budget.entries != 0 || budget.memory != 0 || budget.disk != 0 {
		t.Fatal("close leaked reservation")
	}
}
func TestMemoryCache(t *testing.T) { exerciseCache(t, connectivity.CacheMemory) }
func TestProcessBudgetAcrossCaches(t *testing.T) {
	budget := &Budget{memory: globalMemory - 4, entries: globalEntries - 1}
	a, _ := New(testPolicy(connectivity.CacheMemory), budget, "")
	b, _ := New(testPolicy(connectivity.CacheMemory), budget, "")
	now := time.Now()
	expires := now.Add(time.Second)
	fill := a.Begin(Key{1}, 4, Metadata{}, expires, now)
	if fill == nil {
		t.Fatal("last reservation")
	}
	if b.Begin(Key{2}, 1, Metadata{}, expires, now) != nil {
		t.Fatal("global budget exceeded")
	}
	fill.Abort()
	fill = b.Begin(Key{2}, 1, Metadata{}, expires, now)
	if fill == nil {
		t.Fatal("global release")
	}
	fill.Abort()
	a.Close()
	b.Close()
	if budget.memory != globalMemory-4 || budget.entries != globalEntries-1 {
		t.Fatal("budget mismatch")
	}
}
