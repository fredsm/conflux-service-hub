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

func TestPurgeFencesPendingAndPinned(t *testing.T) {
	c, _ := New(testPolicy(connectivity.CacheMemory), &Budget{}, "")
	defer c.Close()
	now := time.Now()
	expiry := now.Add(time.Second)
	epoch := c.Epoch()
	f := c.BeginAt(Key{1}, 4, Metadata{}, expiry, now, epoch)
	f.Observe([]byte("abcd"))
	if !f.Commit(now) {
		t.Fatal("fill")
	}
	h := c.Lookup(Key{1}, now)
	defer h.Close()
	pending := c.BeginAt(Key{2}, 4, Metadata{}, expiry, now, epoch)
	pending.Observe([]byte("efgh"))
	if !c.Purge() || c.Lookup(Key{1}, now) != nil || pending.Commit(now) {
		t.Fatal("purge fence")
	}
	if c.BeginAt(Key{3}, 1, Metadata{}, expiry, now, epoch) != nil {
		t.Fatal("old request reserved new fill")
	}
	b, err := io.ReadAll(io.NewSectionReader(h, 0, 4))
	if err != nil || string(b) != "abcd" {
		t.Fatal("pinned reader invalidated")
	}
	if s := c.Stats(); s.Entries != 0 || s.Pending != 0 || s.ReservedBytes != 4 || s.Purges != 1 {
		t.Fatalf("stats %+v", s)
	}
	h.Close()
	if c.Stats().ReservedBytes != 0 {
		t.Fatal("pin not released")
	}
}
func TestExpiredCandidateRequiresRefresh(t *testing.T) {
	c, _ := New(testPolicy(connectivity.CacheMemory), &Budget{}, "")
	defer c.Close()
	now := time.Now()
	expires := now.Add(time.Second)
	f := c.Begin(Key{1}, 4, Metadata{Revalidate: true, ETag: `"strong"`}, expires, now)
	f.Observe([]byte("abcd"))
	if !f.Commit(now) {
		t.Fatal("commit")
	}
	if c.Lookup(Key{1}, expires) != nil {
		t.Fatal("stale delivery")
	}
	stale := c.LookupStale(Key{1}, expires)
	if stale == nil {
		t.Fatal("missing revalidation candidate")
	}
	if !c.Refresh(stale, expires.Add(time.Second), expires) {
		t.Fatal("refresh")
	}
	stale.Close()
	hit := c.Lookup(Key{1}, expires)
	if hit == nil {
		t.Fatal("refreshed miss")
	}
	hit.Close()
	if c.LookupStale(Key{1}, expires.Add(2*time.Minute)) != nil || c.Stats().Entries != 0 {
		t.Fatal("retention not bounded")
	}
}
