package httpflux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/cdncache"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/storage"
	"github.com/fredsm/conflux-service-hub/internal/streambuf"
)

const maxRangeSegments = 8
const maxRangePrefetch = int64(16 << 20)

func rangeCacheRequest(r *http.Request) bool {
	if r.Method != "GET" || len(r.Header.Values("Range")) != 1 {
		return false
	}
	if _, ok := parseCDNRange(r.Header.Get("Range")); !ok {
		return false
	}
	for _, key := range []string{"If-Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "Cache-Control", "Pragma", "Authorization", "Cookie"} {
		if len(r.Header.Values(key)) > 0 {
			return false
		}
	}
	return true
}

type segmentSpan struct{ start, size int64 }

func segmentPlan(q cdnRange, total, segment, quota, limit int64) (start, end int64, spans []segmentSpan, ok bool) {
	start, end, ok = q.bounds(total)
	if !ok || segment <= 0 || end-start+1 > limit {
		return 0, 0, nil, false
	}
	var expanded int64
	for pos := start / segment * segment; pos <= end; {
		length := min(segment, total-pos)
		if len(spans) >= maxRangeSegments || length > min(quota, maxRangePrefetch)-expanded {
			return 0, 0, nil, false
		}
		spans = append(spans, segmentSpan{pos, length})
		expanded += length
		pos += length
	}
	return start, end, spans, true
}

type segmentPart struct {
	span segmentSpan
	h    *cdncache.Handle
}
type segmentReader struct{ parts []segmentPart }

func (s *segmentReader) Close() {
	for _, part := range s.parts {
		part.h.Close()
	}
	s.parts = nil
}
func (s *segmentReader) ReadAt(p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := 0
	for _, part := range s.parts {
		if off < part.span.start || off >= part.span.start+part.span.size {
			continue
		}
		want := int(min(int64(len(p)), part.span.start+part.span.size-off))
		got, err := part.h.ReadAt(p[:want], off-part.span.start)
		n += got
		off += int64(got)
		p = p[got:]
		if got != want {
			return n, io.ErrUnexpectedEOF
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return n, err
		}
		if len(p) == 0 {
			return n, nil
		}
	}
	return n, io.EOF
}
func (c *CDN) segmentKey(lease runtime.HTTPLease, src runtime.PreparedCDNSource, name, version string, span segmentSpan) cdncache.Key {
	return c.cacheKey(lease, src, name, fmt.Sprintf("segment:%s:%d:%d", version, span.start, span.size))
}

// Read exactly one complete segment in bounded buffers. Extra bytes,
// cancellation and short/failed IO prevent publication.
func fillSegment(ctx context.Context, cancel context.CancelCauseFunc, r io.Reader, fill *cdncache.Fill, size int64, idle time.Duration) error {
	scratch := streambuf.Acquire()
	defer streambuf.Release(scratch)
	buf := scratch[:]
	var watch responseReadWatch
	var n int64
	for {
		want := min(int64(len(buf)), size-n+1)
		got, err := watch.read(ctx, cancel, r, buf[:int(want)], idle)
		if got > 0 {
			n += int64(got)
			if n > size {
				return io.ErrUnexpectedEOF
			}
			fill.Observe(buf[:got])
		}
		if err == io.EOF {
			if n == size {
				return nil
			}
			return io.ErrUnexpectedEOF
		}
		if err != nil {
			return err
		}
		if got == 0 {
			return io.ErrNoProgress
		}
	}
}
func (c *CDN) rangePolicy(src runtime.PreparedCDNSource) (*cdncache.Cache, *connectivity.CachePolicy) {
	cache, p := c.cache.Load(), c.prepared.CachePolicy
	if cache == nil || p == nil || !p.CacheRanges || !src.Cacheable {
		return nil, nil
	}
	return cache, p
}

func (c *CDN) serveLocalRange(w http.ResponseWriter, r *http.Request, lease runtime.HTTPLease, src runtime.PreparedCDNSource, name string, obj storage.Object, epoch uint64, cancel context.CancelCauseFunc, idle time.Duration, obs *observation, reject func(int, string)) bool {
	cache, p := c.rangePolicy(src)
	if cache == nil {
		return false
	}
	meta := obj.Metadata()
	if meta.Version == "" {
		return false
	}
	q, ok := parseCDNRange(r.Header.Get("Range"))
	if !ok {
		return false
	}
	_, _, spans, ok := segmentPlan(q, meta.Size, p.SegmentBytes, p.MaxBytes, c.prepared.Settings.MaxResponseBytes)
	if !ok {
		return false
	}
	ctx := r.Context()
	reader := &segmentReader{}
	defer reader.Close()
	allHit := true
	for _, span := range spans {
		key := c.segmentKey(lease, src, name, meta.Version, span)
		hit := cache.Lookup(key, time.Now())
		if hit == nil {
			allHit = false
			now := time.Now()
			fill := cache.BeginLocalAt(key, span.size, cdncache.Metadata{}, now.Add(time.Duration(p.DefaultTTLSeconds)*time.Second), now, epoch)
			if fill == nil {
				return false
			}
			err := fillSegment(ctx, cancel, io.NewSectionReader(obj, span.start, span.size), fill, span.size, idle)
			if err != nil || ctx.Err() != nil {
				fill.Abort()
				return false
			}
			current, err := src.Open(ctx, lease, name)
			if err != nil {
				fill.Abort()
				obj.Close()
				reject(503, "source_unavailable")
				return true
			}
			same := current.Metadata() == meta
			current.Close()
			if !same {
				fill.Abort()
				obj.Close()
				reject(503, "source_unavailable")
				return true
			}
			if !fill.Commit(time.Now()) {
				return false
			}
			c.cacheRangeFills.Add(1)
			hit = cache.Lookup(key, time.Now())
			if hit == nil {
				return false
			}
		}
		reader.parts = append(reader.parts, segmentPart{span, hit})
	}
	if allHit {
		c.cacheRangeHits.Add(1)
	}
	c.serveLocal(w, r, lease, src, name, obj, reader, nil, cancel, idle, obs, reject)
	return true
}

// Extract a strict representation description from a HEAD or 206. Strong
// ETags are mandatory; no raw cookie, auth or hop-by-hop header is retained.
func rangeOriginMeta(resp *http.Response, prefix string) (cdncache.Metadata, bool) {
	var m cdncache.Metadata
	h := copyHeaders(resp.Header, nil, []string{"Content-Type", "ETag", "Last-Modified", "Accept-Ranges", "Content-Encoding", "Content-Range"}, true)
	for _, key := range []string{"Content-Type", "ETag", "Last-Modified", "Accept-Ranges", "Content-Encoding", "Content-Range"} {
		if len(resp.Header.Values(key)) > 1 || len(resp.Header.Values(key)) != len(h.Values(key)) {
			return m, false
		}
	}
	if resp.Uncompressed || len(resp.Trailer) > 0 || h.Get("Content-Encoding") != "" && !strings.EqualFold(h.Get("Content-Encoding"), "identity") {
		return m, false
	}
	weak, _, ok := cdnTagParts(h.Get("ETag"))
	if !ok || weak != "" {
		return m, false
	}
	m.ETag = cdnEncodeTag(prefix, h.Get("ETag"))
	m.ContentType = "application/octet-stream"
	if v := h.Get("Content-Type"); v != "" {
		typ, params, err := mime.ParseMediaType(v)
		if err != nil {
			return m, false
		}
		m.ContentType = mime.FormatMediaType(typ, params)
	}
	if v := h.Get("Last-Modified"); v != "" {
		if _, err := http.ParseTime(v); err == nil {
			m.LastModified = v
		}
	}
	if (!strings.HasPrefix(m.ContentType, "image/") || strings.HasPrefix(m.ContentType, "image/svg")) && !strings.HasPrefix(m.ContentType, "audio/") && !strings.HasPrefix(m.ContentType, "video/") {
		m.Disposition = "attachment"
	}
	m.AcceptRanges = "bytes"
	return m, true
}
func rangeOutbound(method, name string, h http.Header) *http.Request {
	return &http.Request{Method: method, URL: &url.URL{Path: "/" + name}, Header: h}
}

// Range cache optimization is confined to the selected source. Unsupported
// HEAD/ranges or exhausted cache fall back to the ordinary live request to
// that same source; origin denials and malformed partials are terminal.
func (c *CDN) serveRemoteRange(w http.ResponseWriter, r *http.Request, lease runtime.HTTPLease, src runtime.PreparedCDNSource, name string, epoch uint64, cancel context.CancelCauseFunc, idle time.Duration, obs *observation, reject func(int, string)) bool {
	cache, p := c.rangePolicy(src)
	if cache == nil {
		return false
	}
	route, ok := runtime.AdmittedRoute(r.Context())
	if !ok || !route.MethodAllowed("HEAD") {
		return false
	}
	q, ok := parseCDNRange(r.Header.Get("Range"))
	if !ok {
		return false
	}
	ctx := r.Context()
	prefix := cdnTagPrefix(lease, src)
	indexKey := c.cacheKey(lease, src, name, "range-index")
	index := cache.Lookup(indexKey, time.Now())
	var meta cdncache.Metadata
	var deadline time.Time
	if index != nil {
		defer index.Close()
		meta = index.Metadata()
		deadline = index.Expires()
	} else {
		started := time.Now()
		resp, err := src.Fetch(ctx, lease, rangeOutbound("HEAD", name, make(http.Header)))
		if err != nil {
			if ctx.Err() != nil {
				reject(504, "response_timeout")
			} else {
				reject(502, "origin_unavailable")
			}
			return true
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			if resp.StatusCode == 404 || resp.StatusCode == 405 || resp.StatusCode == 501 {
				return false
			}
			reject(502, "origin_rejected")
			return true
		}
		var valid bool
		meta, valid = rangeOriginMeta(resp, prefix)
		if !valid || resp.ContentLength <= 0 || resp.Header.Get("Content-Range") != "" || !strings.EqualFold(resp.Header.Get("Accept-Ranges"), "bytes") {
			return false
		}
		meta.Total = resp.ContentLength
		deadline, valid = remoteFreshness(*p, resp.Header, started, time.Now())
		if !valid {
			return false
		}
	}
	start, end, spans, ok := segmentPlan(q, meta.Total, p.SegmentBytes, p.MaxBytes, c.prepared.Settings.MaxResponseBytes)
	if !ok {
		return false
	}
	reader := &segmentReader{}
	defer reader.Close()
	allHit := true
	for _, span := range spans {
		key := c.segmentKey(lease, src, name, meta.ETag, span)
		hit := cache.Lookup(key, time.Now())
		if hit == nil {
			allHit = false
			now := time.Now()
			if !now.Before(deadline) {
				if index != nil {
					cache.Discard(index)
				}
				return false
			}
			fill := cache.BeginAt(key, span.size, cdncache.Metadata{}, deadline, now, epoch)
			if fill == nil {
				return false
			}
			started := time.Now()
			rawTag := cdnDecodeTag(prefix, meta.ETag)
			headers := make(http.Header)
			headers.Set("Range", fmt.Sprintf("bytes=%d-%d", span.start, span.start+span.size-1))
			headers.Set("If-Match", rawTag)
			resp, err := src.Fetch(ctx, lease, rangeOutbound("GET", name, headers))
			if err != nil {
				fill.Abort()
				if index != nil {
					cache.Discard(index)
				}
				if ctx.Err() != nil {
					reject(504, "response_timeout")
				} else {
					reject(502, "origin_unavailable")
				}
				return true
			}
			if resp.StatusCode != 206 {
				resp.Body.Close()
				fill.Abort()
				if index != nil {
					cache.Discard(index)
				}
				if resp.StatusCode == 200 || resp.StatusCode == 412 || resp.StatusCode == 416 {
					return false
				}
				reject(502, "origin_rejected")
				return true
			}
			got, valid := rangeOriginMeta(resp, prefix)
			expectedRange := fmt.Sprintf("bytes %d-%d/%d", span.start, span.start+span.size-1, meta.Total)
			if !valid || got.ETag != meta.ETag || got.ContentType != meta.ContentType || resp.Header.Get("Content-Range") != expectedRange || resp.ContentLength != span.size {
				resp.Body.Close()
				fill.Abort()
				if index != nil {
					cache.Discard(index)
				}
				reject(502, "invalid_origin_response")
				return true
			}
			fresh, freshOK := remoteFreshness(*p, resp.Header, started, time.Now())
			// A segment cannot outlive either the HEAD or its own freshness.
			if !freshOK {
				resp.Body.Close()
				fill.Abort()
				if index != nil {
					cache.Discard(index)
				}
				return false
			}
			fill.Shorten(fresh)
			err = fillSegment(ctx, cancel, resp.Body, fill, span.size, idle)
			trailers := len(resp.Trailer) > 0
			resp.Body.Close()
			if err != nil || trailers {
				fill.Abort()
				if index != nil {
					cache.Discard(index)
				}
				if ctx.Err() != nil {
					reject(504, "response_timeout")
				} else {
					reject(502, "invalid_origin_response")
				}
				return true
			}
			if ctx.Err() != nil || c.prepared.Check(ctx, lease) != nil {
				fill.Abort()
				reject(503, "source_unavailable")
				return true
			}
			if !fill.Commit(time.Now()) {
				return false
			}
			c.cacheRangeFills.Add(1)
			hit = cache.Lookup(key, time.Now())
			if hit == nil {
				return false
			}
		}
		reader.parts = append(reader.parts, segmentPart{span, hit})
	}
	if !time.Now().Before(deadline) {
		return false
	}
	for _, part := range reader.parts {
		if !time.Now().Before(part.h.Expires()) {
			return false
		}
	}
	if c.prepared.Check(ctx, lease) != nil {
		reject(503, "source_unavailable")
		return true
	}
	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(nextDeadline(ctx, idle)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		reject(503, "response_unavailable")
		return true
	}
	if index == nil {
		now := time.Now()
		fill := cache.BeginAt(indexKey, 0, meta, deadline, now, epoch)
		if fill != nil {
			fill.Commit(now)
		}
	}
	if allHit {
		c.cacheRangeHits.Add(1)
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Content-Type", meta.ContentType)
	h.Set("ETag", meta.ETag)
	h.Set("Accept-Ranges", "bytes")
	if meta.LastModified != "" {
		h.Set("Last-Modified", meta.LastModified)
	}
	if meta.Disposition != "" {
		h.Set("Content-Disposition", meta.Disposition)
	}
	n := end - start + 1
	h.Set("Content-Length", strconv.FormatInt(n, 10))
	h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, meta.Total))
	obs.status = 206
	w.WriteHeader(206)
	if err := copyResponse(ctx, cancel, rc, w, io.NewSectionReader(reader, start, n), c.prepared.Settings.MaxResponseBytes, n, idle, false, &obs.m.responseBytes); err != nil {
		obs.abort(err, ctx)
		panic(http.ErrAbortHandler)
	}
	obs.complete()
	return true
}
