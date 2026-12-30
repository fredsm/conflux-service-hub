package httpflux

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/cdncache"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/storage"
)

type CDN struct {
	id                                                  string
	prepared                                            runtime.PreparedCDN
	running                                             atomic.Bool
	slots                                               chan struct{}
	metrics                                             httpCounters
	cache                                               atomic.Pointer[cdncache.Cache]
	cacheHits, cacheMisses, cacheStores, cacheBypasses  atomic.Uint64
	cacheRangeHits, cacheRangeFills, cacheRevalidations atomic.Uint64
	sourceMetrics                                       []cdnSourceCounters
}

type cdnSourceCounters struct {
	attempts, misses, completed, failures atomic.Uint64
}

func NewCDN(id string, p runtime.PreparedCDN) (*CDN, error) {
	if id == "" || !p.Settings.DeliveryEnabled() || p.Settings.MaxConcurrentRequests < 1 || p.Settings.MaxConcurrentRequests > 64 {
		return nil, flux.ErrCDNSettings
	}
	return &CDN{id: id, prepared: p, slots: make(chan struct{}, p.Settings.MaxConcurrentRequests), metrics: httpCounters{started: time.Now().UTC()}, sourceMetrics: make([]cdnSourceCounters, len(p.Sources))}, nil
}
func (c *CDN) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.prepared.Check == nil || len(c.prepared.Sources) != len(c.prepared.Settings.Sources) {
		return storage.ErrUnavailable
	}
	if c.prepared.Settings.CachePolicyID != "" {
		if c.prepared.CachePolicy == nil {
			return cdncache.ErrUnavailable
		}
		cache, err := cdncache.New(*c.prepared.CachePolicy, c.prepared.CacheBudget, c.prepared.CacheRoot)
		if err != nil {
			return err
		}
		if err = cache.Probe(); err != nil {
			cache.Close()
			return err
		}
		if prior := c.cache.Swap(cache); prior != nil {
			prior.Close()
		}
		cache.StartMaintenance()
	}
	c.running.Store(true)
	return nil
}
func (c *CDN) Stop(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.running.Store(false)
	if cache := c.cache.Swap(nil); cache != nil {
		cache.Close()
	}
	return nil
}
func (c *CDN) ManagesHTTPBodyLimits() bool { return true }
func (c *CDN) HTTPMetrics() runtime.HTTPMetrics {
	m := c.metrics.snapshot()
	m.CacheHits = c.cacheHits.Load()
	m.CacheMisses = c.cacheMisses.Load()
	m.CacheStores = c.cacheStores.Load()
	m.CacheBypasses = c.cacheBypasses.Load()
	m.CacheRangeHits = c.cacheRangeHits.Load()
	m.CacheRangeFills = c.cacheRangeFills.Load()
	m.CacheRevalidations = c.cacheRevalidations.Load()
	for i, src := range c.prepared.Sources {
		if i >= len(c.prepared.Settings.Sources) {
			break
		}
		counter := &c.sourceMetrics[i]
		m.CDNSources = append(m.CDNSources, runtime.CDNSourceMetrics{ResourceID: src.ID, Kind: c.prepared.Settings.Sources[i].Kind, Revision: src.Revision, Attempts: counter.attempts.Load(), Misses: counter.misses.Load(), Completed: counter.completed.Load(), Failures: counter.failures.Load()})
	}
	if cache := c.cache.Load(); cache != nil {
		m.CacheEnabled = true
		s := cache.Stats()
		m.CacheEntries = uint64(s.Entries)
		m.CachePending = uint64(s.Pending)
		m.CacheReservedBytes = uint64(s.ReservedBytes)
		m.CacheEvictions = s.Evictions
		m.CacheExpirations = s.Expirations
		m.CachePurges = s.Purges
 m.CacheLocalInvalidations=s.LocalInvalidations
	}
	return m
}
func (c *CDN) PurgeCache() bool {
	cache := c.cache.Load()
	return cache != nil && cache.Purge()
}

func (c *CDN) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	lease, ok := runtime.CoreHTTPLease(r.Context())
	route, admitted := runtime.AdmittedRoute(r.Context())
	if !c.running.Load() || !ok || !admitted || lease.FluxID != c.id || lease.Revision == 0 || route.FluxID != c.id {
		fail(w, 503, "flux_unavailable")
		return
	}
	obs := c.metrics.begin()
	defer obs.finishTrace(r.Context())
	reject := func(n int, code string) { obs.status = n; obs.reject(code); fail(w, n, code) }
	if route.Action != "read" || !route.MethodAllowed(r.Method) || (r.Method != "GET" && r.Method != "HEAD") {
		w.Header().Set("Allow", "GET, HEAD")
		reject(405, "method_not_allowed")
		return
	}
	rc := http.NewResponseController(w)
	if !cdnBodyShape(r) {
		rejectCDNBody(w,r,rc,reject)
		return
	}
	if r.URL == nil || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		reject(400, "invalid_path")
		return
	}
	settings := c.prepared.Settings
	names := make([]string, len(settings.Sources))
	for i, source := range settings.Sources {
		name, err := source.ObjectPath(route.PathPrefix, r.URL.Path)
		if err != nil {
			reject(404, "object_not_found")
			return
		}
		names[i] = name
	}
	if settings.RangeRequests {
		values := r.Header.Values("Range")
		if len(values) > 1 || len(values) == 1 && (len(values[0]) > 1024 || strings.Count(values[0], ",") >= 8) || len(r.Header.Values("If-Range")) > 1 {
			reject(400, "range_limit")
			return
		}
	}
	select {
	case c.slots <- struct{}{}:
		c.metrics.acquire()
		defer func() { c.metrics.release(); <-c.slots }()
	default:
		reject(429, "flux_busy")
		return
	}
	deadline, stop := context.WithTimeout(r.Context(), time.Duration(settings.MaxDurationSeconds)*time.Second)
	defer stop()
	// HTTP/3 exposes a request stream even for bodyless GET/HEAD. Prove
	// EOF after authentication and admission, before opening any source.
	// Do not treat omitted/zero Content-Length as proof of an empty stream.
	if r.ProtoMajor == 3 {
		r = r.WithContext(deadline)
		if !cdnConfirmHTTP3Empty(w,r,settings.MaxDurationSeconds) {
			rejectCDNBody(w,r,rc,reject)
			return
		}
	}
	ctx, cancel := context.WithCancelCause(deadline)
	defer cancel(nil)
	idle := time.Duration(settings.ResponseIdleSeconds) * time.Second
	if err := c.prepared.Check(ctx, lease); err != nil {
		reject(503, "source_unavailable")
		return
	}
	cacheAllowed := cacheRequest(r)
	rangeAllowed := settings.RangeRequests && rangeCacheRequest(r)
	var cacheEpoch,localEpoch uint64
	if cache := c.cache.Load(); cache != nil {
		cacheEpoch = cache.Epoch()
 localEpoch=cache.LocalEpoch()
	}
	r = r.Clone(ctx)
	if !settings.RangeRequests {
		r.Header.Del("Range")
		r.Header.Del("If-Range")
	}
	if len(names) > 1 {
		r.Header.Del("If-Modified-Since")
		if _, err := http.ParseTime(r.Header.Get("If-Range")); err == nil {
			r.Header.Del("Range")
			r.Header.Del("If-Range")
		}
	}
	for i, src := range c.prepared.Sources {
		counter := &c.sourceMetrics[i]
		counter.attempts.Add(1)
		missed := false
		defer func() {
			switch {
			case missed:
				counter.misses.Add(1)
			case obs.outcome == "completed" && obs.status >= 200 && obs.status < 400:
				counter.completed.Add(1)
			default:
				counter.failures.Add(1)
			}
		}()
		if src.Fetch != nil {
			if rangeAllowed && c.serveRemoteRange(w, r, lease, src, names[i], cacheEpoch, cancel, idle, obs, reject) {
				return
			}
			if c.serveRemote(w, r, lease, src, names[i], cacheAllowed, cacheEpoch, cancel, idle, obs, reject) {
				missed = true
				continue
			}
			return
		}
		obj, err := src.Open(ctx, lease, names[i])
		if errors.Is(err, storage.ErrNotFound) {
			missed = true
			continue
		}
		if err != nil {
			switch {
			case errors.Is(err, storage.ErrBusy):
				reject(429, "flux_busy")
			case errors.Is(err, context.DeadlineExceeded):
				reject(504, "response_timeout")
			case errors.Is(err, storage.ErrNotFound), errors.Is(err, storage.ErrDenied), errors.Is(err, storage.ErrInvalidPath):
				reject(404, "object_not_found")
			default:
				reject(503, "storage_unavailable")
			}
			return
		}
		if rangeAllowed && c.serveLocalRange(w, r, lease, src, names[i], obj, localEpoch, cancel, idle, obs, reject) {
			return
		}
		c.serveLocalCached(w, r, lease, src, names[i], obj, cacheAllowed, localEpoch, cancel, idle, obs, reject)
		return
	}
	reject(404, "object_not_found")
}
func (c *CDN) serveLocal(w http.ResponseWriter, r *http.Request, lease runtime.HTTPLease, src runtime.PreparedCDNSource, name string, obj storage.Object, readerAt io.ReaderAt, fill *cdncache.Fill, cancel context.CancelCauseFunc, idle time.Duration, obs *observation, reject func(int, string)) {
	ctx := r.Context()
	rc := http.NewResponseController(w)
	settings := c.prepared.Settings
	var err error
	defer obj.Close()
	meta := obj.Metadata()
	if meta.Size < 0 {
		reject(503, "storage_unavailable")
		return
	}
	if ctx.Err() != nil {
		reject(504, "response_timeout")
		return
	}
	media := mime.TypeByExtension(strings.ToLower(path.Ext(name)))
	if media == "" {
		media = "application/octet-stream"
	}
	h := w.Header()
	h.Set("Content-Type", media)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	// Prevent active content from executing in the service origin. Raster,
	// audio and video content can be rendered without script privileges.
	if !strings.HasPrefix(media, "image/") || strings.HasPrefix(media, "image/svg") {
		if !strings.HasPrefix(media, "audio/") && !strings.HasPrefix(media, "video/") {
			h.Set("Content-Disposition", "attachment")
		}
	}
	if meta.Version != "" {
		hash := sha256.Sum256([]byte(fmt.Sprintf("%d:%s:%d:%s", lease.Revision, src.ID, src.Revision, meta.Version)))
		h.Set("ETag", fmt.Sprintf("W/\"%x\"", hash))
	}
	cw := &cdnWriter{ResponseWriter: w, rc: rc, ctx: ctx, idle: idle, limit: settings.MaxResponseBytes, head: r.Method == "HEAD", ranges: settings.RangeRequests, obs: obs, fill: fill}
	// A section fixes the response length to the opened descriptor's observed
	// size; no extra bytes can leak if the file grows during a transfer.
	reader := io.NewSectionReader(cdnReaderAt{ctx: ctx, idle: idle, r: readerAt, cancel: cancel}, 0, meta.Size)
	http.ServeContent(cw, r, path.Base(name), meta.Modified, reader)
	if cw.rejected {
		return
	}
	if cw.err != nil || cw.expected >= 0 && !cw.head && cw.sent != cw.expected {
		obs.abort(cw.err, ctx)
		panic(http.ErrAbortHandler)
	}
	if err = rc.SetWriteDeadline(nextDeadline(ctx, idle)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		obs.abort(err, ctx)
		panic(http.ErrAbortHandler)
	}
	if err = rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		obs.abort(err, ctx)
		panic(http.ErrAbortHandler)
	}
	obs.complete()
}

// ReadAt checks cancellation and elapsed idle time without leaving an
// unbounded goroutine behind on a stalled mounted filesystem operation.
type cdnReaderAt struct {
	ctx    context.Context
	idle   time.Duration
	r      io.ReaderAt
	cancel context.CancelCauseFunc
}

func (r cdnReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	start := time.Now()
	n, err := r.r.ReadAt(p, off)
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	if time.Since(start) > r.idle {
		r.cancel(errResponseIdle)
		return 0, errResponseIdle
	}
	return n, err
}

// ServeContent implements preconditions and single/multipart ranges. Gate
// its exact response Content-Length before committing headers, and detect
// short reads/writes that ServeContent itself does not return to callers.
type cdnWriter struct {
	http.ResponseWriter
	rc                              *http.ResponseController
	ctx                             context.Context
	idle                            time.Duration
	limit                           int64
	head, ranges, started, rejected bool
	expected, sent                  int64
	err                             error
	obs                             *observation
	fill                            *cdncache.Fill
}

func (w *cdnWriter) WriteHeader(status int) {
	if w.started {
		return
	}
	w.started = true
	w.expected = -1
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if !w.ranges {
		h.Set("Accept-Ranges", "none")
	}
	if (status == 200 || status == 206) && !w.head {
		n, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64)
		if err != nil || n < 0 || n > w.limit {
			for _, key := range []string{"Content-Length", "Content-Range", "Content-Disposition", "ETag", "Last-Modified", "Accept-Ranges"} {
				h.Del(key)
			}
			w.rejected = true
			w.obs.status = 413
			w.obs.reject("cdn_response_too_large")
			fail(w.ResponseWriter, 413, "response_too_large")
			return
		}
		w.expected = n
	}
	if err := w.ctx.Err(); err != nil {
		w.err = err
		return
	}
	if err := w.rc.SetWriteDeadline(nextDeadline(w.ctx, w.idle)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		w.err = err
		return
	}
	w.obs.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *cdnWriter) Write(p []byte) (int, error) {
	if !w.started {
		w.WriteHeader(200)
	}
	if w.rejected {
		return 0, errResponseLimit
	}
	if w.err != nil {
		return 0, w.err
	}
	if w.head {
		return len(p), nil
	}
	if err := w.ctx.Err(); err != nil {
		w.err = err
		return 0, err
	}
	if w.expected >= 0 && int64(len(p)) > w.expected-w.sent {
		w.err = errResponseLimit
		return 0, w.err
	}
	if err := w.rc.SetWriteDeadline(nextDeadline(w.ctx, w.idle)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		w.err = err
		return 0, err
	}
	n, err := w.ResponseWriter.Write(p)
	if n > 0 && w.obs.status == 200 && w.fill != nil {
		w.fill.Observe(p[:n])
	}
	w.sent += int64(n)
	w.obs.m.responseBytes.Add(uint64(n))
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, err
}
