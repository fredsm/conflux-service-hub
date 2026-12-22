// Package cdncache implements disposable, bounded whole-object and segment storage.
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
 // Registry lock is never held while acquiring a cache lock or budget lock.
 registryMu sync.Mutex
 caches map[*Cache]struct{}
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
	Total                                                      int64
	Revalidate                                                 bool
}

func (m Metadata) bounded() bool {
	return len(m.ContentType)+len(m.ETag)+len(m.LastModified)+len(m.AcceptRanges)+len(m.Disposition) <= 4096
}

type Key [32]byte
type entry struct {
	key         Key
	size        int64
	meta        Metadata
	expires     time.Time
	retainUntil time.Time
	epoch       uint64
 local bool
	used        uint64
	data        []byte
	file        *os.File
	pins        int
	retired     bool
}
type Cache struct {
	mu                             sync.Mutex
	policy                         connectivity.CachePolicy
	budget                         *Budget
	root                           string
	entries                        map[Key]*entry
	pending                        map[Key]*entry
	bytes                          int64
	count                          int
	tick                           uint64
	nextExpiry                     time.Time // conservative lower bound of visible retention deadlines
	expiryKnown                    bool
	closed                         bool
	epoch                          uint64
 localEpoch uint64
 localInvalidations uint64
	stop                           chan struct{}
	evictions, expirations, purges uint64
}

// New performs no I/O; Probe is called only when starting a real instance.
func New(p connectivity.CachePolicy, b *Budget, root string) (*Cache, error) {
	if !p.Valid() || b == nil || p.Mode == connectivity.CacheDisk && root == "" {
		return nil, ErrUnavailable
	}
	c:=&Cache{policy: p, budget: b, root: root, entries: make(map[Key]*entry), pending: make(map[Key]*entry), epoch: 1,localEpoch:1}
 b.register(c)
 return c,nil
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
	if len(c.entries) == 0 {
		c.nextExpiry = time.Time{}
		c.expiryKnown = false
	}
	e.retired = true
	if e.pins == 0 {
		c.free(e)
	}
}
// noteExpiry keeps a conservative earliest deadline. Retirement and a refresh
// that moves the old minimum later may leave it early (never late). All callers
// hold c.mu; pending fills are excluded until published.
func (c *Cache) noteExpiry(until time.Time) {
	if !c.expiryKnown || until.Before(c.nextExpiry) {
		c.nextExpiry = until
		c.expiryKnown = true
	}
}
func (c *Cache) expire(now time.Time) {
	if len(c.entries) == 0 || (c.expiryKnown && now.Before(c.nextExpiry)) {
		return
	}
	c.nextExpiry = time.Time{}
	c.expiryKnown = false
	for _, e := range c.entries {
		if !now.Before(e.retainUntil) {
			c.retire(e)
			c.expirations++
		} else {
			c.noteExpiry(e.retainUntil)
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
	c.evictions++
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
	if e == nil || !now.Before(e.expires) {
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
func (h *Handle) Expires() time.Time {
	h.cache.mu.Lock()
	defer h.cache.mu.Unlock()
	return h.e.expires
}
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
	return c.BeginAt(key, size, meta, expires, now, c.Epoch())
}
func (c *Cache) Epoch() uint64 { c.mu.Lock(); defer c.mu.Unlock(); return c.epoch }
func(c *Cache) LocalEpoch()uint64{c.mu.Lock();defer c.mu.Unlock();return c.localEpoch}

// A request captures the epoch before origin or filesystem IO. Purge fences
// even a fill that has not yet acquired its reservation.
func (c *Cache) BeginAt(key Key, size int64, meta Metadata, expires, now time.Time, epoch uint64) *Fill {
 return c.beginAt(key,size,meta,expires,now,epoch,false)
}
// BeginLocalAt fences local representations independently of remote fills.
func(c *Cache) BeginLocalAt(key Key,size int64,meta Metadata,expires,now time.Time,epoch uint64)*Fill{
 return c.beginAt(key,size,meta,expires,now,epoch,true)
}
func(c *Cache) beginAt(key Key,size int64,meta Metadata,expires,now time.Time,epoch uint64,local bool)*Fill{
	if size < 0 || size > c.policy.MaxObjectBytes || !meta.bounded() || !now.Before(expires) {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || epoch != c.generation(local) {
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
	e := &entry{key: key, size: size, meta: meta, expires: expires, retainUntil: expires, epoch: epoch,local:local}
	if meta.Revalidate {
		e.retainUntil = expires.Add(time.Minute)
	}
	c.bytes += size
	c.count++
	if c.policy.Mode == connectivity.CacheDisk && size > 0 {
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

// Shorten before commit if the origin's response limits freshness further.
func (f *Fill) Shorten(expires time.Time) {
	if f == nil || f.done || !expires.Before(f.e.expires) {
		return
	}
	f.e.expires = expires
	f.e.retainUntil = expires
	if f.e.meta.Revalidate {
		f.e.retainUntil = expires.Add(time.Minute)
	}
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
	if c.closed || f.e.epoch != c.generation(f.e.local) || f.written != f.e.size || !now.Before(f.e.expires) {
		c.free(f.e)
		return false
	}
	c.tick++
	f.e.used = c.tick
	c.entries[f.e.key] = f.e
	c.noteExpiry(f.e.retainUntil)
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
	if c.closed {
		return
	}
	c.closed = true
 c.budget.unregister(c)
	if c.stop != nil {
		close(c.stop)
	}
	for _, e := range c.entries {
		c.retire(e)
	}
	// Pending request owners will abort/commit; keep their reservation until
	// they finish instead of closing a descriptor under a running writer.
}

// Stale candidates are never delivery hits. They remain bounded and may
// only be refreshed after the caller proves the strong origin validator.
func (c *Cache) LookupStale(key Key, now time.Time) *Handle {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.expire(now)
	e := c.entries[key]
	if e == nil || !e.meta.Revalidate || now.Before(e.expires) {
		return nil
	}
	e.pins++
	return &Handle{cache: c, e: e}
}
func (c *Cache) Refresh(h *Handle, expires, now time.Time) bool {
	if h == nil || h.cache != c || !now.Before(expires) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e := h.e
	if c.closed || e.retired || c.entries[e.key] != e || !e.meta.Revalidate || !now.Before(e.retainUntil) {
		return false
	}
	e.expires = expires
	e.retainUntil = expires.Add(time.Minute)
	c.noteExpiry(e.retainUntil)
	c.tick++
	e.used = c.tick
	return true
}
func (c *Cache) Discard(h *Handle) {
	if h == nil || h.cache != c {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries[h.e.key] == h.e {
		c.retire(h.e)
	}
}

type Stats struct {
	Entries, Pending, ReservedEntries int
	ReservedBytes                     int64
	Evictions, Expirations, Purges    uint64
 LocalInvalidations uint64
}

func (c *Cache) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Stats{Entries: len(c.entries), Pending: len(c.pending), ReservedEntries: c.count, ReservedBytes: c.bytes, Evictions: c.evictions, Expirations: c.expirations, Purges: c.purges,LocalInvalidations:c.localInvalidations}
}
func (c *Cache) Purge() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.epoch++
 c.localEpoch++
	c.purges++
	for _, e := range c.entries {
		c.retire(e)
	}
	return true
}

// Sweep is bounded by the per-Flux entry cap; no network or filesystem
// enumeration is performed. The worker ends with the running instance.
func (c *Cache) StartMaintenance() {
	c.mu.Lock()
	if c.closed || c.stop != nil {
		c.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	c.stop = stop
	c.mu.Unlock()
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-ticker.C:
				c.mu.Lock()
				if !c.closed {
					c.expire(now)
				}
				c.mu.Unlock()
			}
		}
	}()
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

// generation is called under the cache mutex.
func(c *Cache) generation(local bool)uint64{if local{return c.localEpoch};return c.epoch}
func(b *Budget) register(c *Cache){
 b.registryMu.Lock();defer b.registryMu.Unlock()
 if b.caches==nil{b.caches=make(map[*Cache]struct{})}
 b.caches[c]=struct{}{}
}
func(b *Budget) unregister(c *Cache){b.registryMu.Lock();delete(b.caches,c);b.registryMu.Unlock()}

// InvalidateLocal is a trusted process-local publication fence. The cache
// does not possess filesystem authority or receive object paths. Retire
// all local entries conservatively: different registered roots or mounts
// may alias the same bytes. Remote entries and their in-flight fills remain.
func(b *Budget) InvalidateLocal(){
 b.registryMu.Lock()
 caches:=make([]*Cache,0,len(b.caches));for c:=range b.caches{caches=append(caches,c)}
 b.registryMu.Unlock()
 for _,c:=range caches{c.invalidateLocal()}
}
func(c *Cache) invalidateLocal(){
 c.mu.Lock();defer c.mu.Unlock()
 if c.closed{return}
 c.localEpoch++
 c.localInvalidations++
 for _,e:=range c.entries{if e.local{c.retire(e)}}
 // Pending local fills are fenced by the epoch; existing readers own
 // their immutable handles until Close. Do not free a live writer.
}
