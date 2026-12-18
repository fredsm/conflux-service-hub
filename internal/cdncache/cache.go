// Package cdncache implements disposable, bounded whole-object storage.
// It has no authority to resolve routes, files, origins or credentials.
package cdncache

import (
	"bytes"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

const (
	maxEntries    = 256
	globalEntries = 1024
	globalMemory  = int64(256 << 20)
	globalDisk    = int64(1 << 40)
)

var ErrUnavailable = errors.New("CDN cache unavailable")

// Budget includes pending fills and evicted-but-pinned readers, not just
// visible entries. A process shares one budget across all Flux revisions.
type Budget struct {
	mu           sync.Mutex
	memory, disk int64
	entries      int
}

func (b *Budget) reserve(mode, root string, n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries >= globalEntries {
		return false
	}
	if mode == connectivity.CacheMemory {
		if n > globalMemory-b.memory {
			return false
		}
		b.memory += n
	} else {
		if n > globalDisk-b.disk || !diskRoom(root, n, b.disk) {
			return false
		}
		b.disk += n
	}
	b.entries++
	return true
}
func (b *Budget) release(mode string, n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if mode == connectivity.CacheMemory {
		b.memory -= n
	} else {
		b.disk -= n
	}
	b.entries--
}

// Metadata contains only downstream-safe representation headers, never
// raw origin headers, authorization, cookies or untrusted paths.
type Metadata struct {
	ContentType, ETag, LastModified, AcceptRanges, Disposition string
}

func (m Metadata) bounded() bool {
	return len(m.ContentType)+len(m.ETag)+len(m.LastModified)+len(m.AcceptRanges)+len(m.Disposition) <= 4096
}

type Key [32]byte
type entry struct {
	key     Key
	size    int64
	meta    Metadata
	expires time.Time
	used    uint64
	data    []byte
	file    *os.File
	pins    int
	retired bool
}
type Cache struct {
	mu      sync.Mutex
	policy  connectivity.CachePolicy
	budget  *Budget
	root    string
	entries map[Key]*entry
	pending map[Key]*entry
	bytes   int64
	count   int
	tick    uint64
	closed  bool
}

// New performs no I/O; Probe is called only when starting a real instance.
func New(p connectivity.CachePolicy, b *Budget, root string) (*Cache, error) {
	if !p.Valid() || p.CacheRanges || b == nil || p.Mode == connectivity.CacheDisk && root == "" {
		return nil, ErrUnavailable
	}
	return &Cache{policy: p, budget: b, root: root, entries: make(map[Key]*entry), pending: make(map[Key]*entry)}, nil
}
func (c *Cache) Probe() error {
	if c.policy.Mode == connectivity.CacheDisk {
		f, err := anonymousFile(c.root)
		if err != nil {
			return ErrUnavailable
		}
		return f.Close()
	}
	return nil
}
func (c *Cache) free(e *entry) {
	if e.file != nil {
		_ = e.file.Close()
		e.file = nil
	}
	e.data = nil
	c.bytes -= e.size
	c.count--
	c.budget.release(c.policy.Mode, e.size)
}
func (c *Cache) retire(e *entry) {
	delete(c.entries, e.key)
	e.retired = true
	if e.pins == 0 {
		c.free(e)
	}
}
func (c *Cache) expire(now time.Time) {
	for _, e := range c.entries {
		if !now.Before(e.expires) {
			c.retire(e)
		}
	}
}
func (c *Cache) evict() bool {
	var oldest *entry
	for _, e := range c.entries {
		if e.pins == 0 && (oldest == nil || e.used < oldest.used) {
			oldest = e
		}
	}
	if oldest == nil {
		return false
	}
	c.retire(oldest)
	return true
}

// Lookup returns an immutable pinned representation. Eviction does not
// release its budget or descriptor until the reader closes.
func (c *Cache) Lookup(key Key, now time.Time) *Handle {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.expire(now)
	e := c.entries[key]
	if e == nil {
		return nil
	}
	e.pins++
	c.tick++
	e.used = c.tick
	return &Handle{cache: c, e: e}
}

type Handle struct {
	cache *Cache
	e     *entry
	once  sync.Once
}

func (h *Handle) Size() int64        { return h.e.size }
func (h *Handle) Metadata() Metadata { return h.e.meta }
func (h *Handle) ReadAt(p []byte, off int64) (int, error) {
	if h.e.file != nil {
		return h.e.file.ReadAt(p, off)
	}
	return bytes.NewReader(h.e.data).ReadAt(p, off)
}
func (h *Handle) Close() error {
	h.once.Do(func() {
		c := h.cache
		c.mu.Lock()
		defer c.mu.Unlock()
		h.e.pins--
		if h.e.retired && h.e.pins == 0 {
			c.free(h.e)
		}
	})
	return nil
}

// Begin reserves the entire known size before any body is read. Duplicate
// fills bypass rather than creating unbounded queues or allocations.
func (c *Cache) Begin(key Key, size int64, meta Metadata, expires, now time.Time) *Fill {
	if size < 0 || size > c.policy.MaxObjectBytes || !meta.bounded() || !now.Before(expires) {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.expire(now)
	if c.entries[key] != nil || c.pending[key] != nil {
		return nil
	}
	for c.count >= maxEntries || size > c.policy.MaxBytes-c.bytes {
		if !c.evict() {
			return nil
		}
	}
	for !c.budget.reserve(c.policy.Mode, c.root, size) {
		if !c.evict() {
			return nil
		}
	}
	e := &entry{key: key, size: size, meta: meta, expires: expires}
	c.bytes += size
	c.count++
	if c.policy.Mode == connectivity.CacheDisk {
		f, err := anonymousFile(c.root)
		if err != nil {
			c.free(e)
			return nil
		}
		e.file = f
	} else {
		e.data = make([]byte, int(size))
	}
	c.pending[key] = e
	return &Fill{cache: c, e: e}
}

// Fill is owned by one request. Observe is best-effort and never changes
// the delivery result if cache IO fails. Publish requires an exact body.
type Fill struct {
	cache   *Cache
	e       *entry
	written int64
	done    bool
}

func (f *Fill) Observe(p []byte) {
	if f == nil || f.done {
		return
	}
	if int64(len(p)) > f.e.size-f.written {
		f.Abort()
		return
	}
	if f.e.file != nil {
		n, err := f.e.file.Write(p)
		if err != nil || n != len(p) {
			f.Abort()
			return
		}
	} else {
		copy(f.e.data[int(f.written):], p)
	}
	f.written += int64(len(p))
}
func (f *Fill) Commit(now time.Time) bool {
	if f == nil || f.done {
		return false
	}
	f.done = true
	c := f.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.pending, f.e.key)
	if c.closed || f.written != f.e.size || !now.Before(f.e.expires) {
		c.free(f.e)
		return false
	}
	c.tick++
	f.e.used = c.tick
	c.entries[f.e.key] = f.e
	return true
}
func (f *Fill) Abort() {
	if f == nil || f.done {
		return
	}
	f.done = true
	c := f.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.pending, f.e.key)
	c.free(f.e)
}
func (c *Cache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for _, e := range c.entries {
		c.retire(e)
	}
	// Pending request owners will abort/commit; keep their reservation until
	// they finish instead of closing a descriptor under a running writer.
}

// Reader observes only bytes actually returned by the origin reader. A
// failed or incomplete downstream transfer never commits the pending fill.
func (f *Fill) Reader(r io.Reader) io.Reader {
	if f == nil {
		return r
	}
	return &observingReader{r: r, fill: f}
}

type observingReader struct {
	r    io.Reader
	fill *Fill
}

func (r *observingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.fill.Observe(p[:n])
	}
	return n, err
}
