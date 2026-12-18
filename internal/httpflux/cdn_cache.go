package httpflux

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/cdncache"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/storage"
)

// Whole-object caching never normalizes a range or conditional request into
// a full fetch. Client cache directives and credentials also bypass.
func cacheRequest(r *http.Request) bool {
	if r.Method != "GET" {
		return false
	}
	for _, key := range []string{"Range", "If-Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "Cache-Control", "Pragma", "Authorization", "Cookie"} {
		if len(r.Header.Values(key)) > 0 {
			return false
		}
	}
	return true
}
func (c *CDN) cacheKey(lease runtime.HTTPLease, src runtime.PreparedCDNSource, name, version string) cdncache.Key {
	// All fields are trusted canonical IDs, numeric revisions, a canonical
	// mapped path and an opaque local version. No URL query or caller identity.
	return sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d\x00%s\x00%d\x00%d\x00%s\x00%s", lease.FluxID, lease.Revision, src.ID, src.Revision, c.prepared.CacheRevision, name, version)))
}
func (c *CDN) serveLocalCached(w http.ResponseWriter, r *http.Request, lease runtime.HTTPLease, src runtime.PreparedCDNSource, name string, obj storage.Object, cacheAllowed bool, epoch uint64, cancel context.CancelCauseFunc, idle time.Duration, obs *observation, reject func(int, string)) {
	cache := c.cache.Load()
	meta := obj.Metadata()
	if cache == nil || !src.Cacheable || !cacheAllowed || meta.Version == "" || meta.Size < 0 || meta.Size > c.prepared.Settings.MaxResponseBytes || meta.Size > c.prepared.CachePolicy.MaxObjectBytes {
		if cache != nil {
			c.cacheBypasses.Add(1)
		}
		c.serveLocal(w, r, lease, src, name, obj, obj, nil, cancel, idle, obs, reject)
		return
	}
	// A cache hit still requires a live successful secure Open. A changed
	// inode/version, missing mount or denied object never returns cached bytes.
	key := c.cacheKey(lease, src, name, meta.Version)
	now := time.Now()
	if h := cache.Lookup(key, now); h != nil {
		defer h.Close()
		c.cacheHits.Add(1)
		c.serveLocal(w, r, lease, src, name, obj, h, nil, cancel, idle, obs, reject)
		return
	}
	c.cacheMisses.Add(1)
	fill := cache.BeginLocalAt(key, meta.Size, cdncache.Metadata{}, now.Add(time.Duration(c.prepared.CachePolicy.DefaultTTLSeconds)*time.Second), now, epoch)
	defer fill.Abort()
	c.serveLocal(w, r, lease, src, name, obj, obj, fill, cancel, idle, obs, reject)
	if fill == nil || obs.outcome != "completed" || obs.status != 200 || r.Context().Err() != nil {
		return
	}
	// Do not publish if the physical file or mount changed during streaming.
	current, err := src.Open(r.Context(), lease, name)
	if err != nil {
		return
	}
	same := current.Metadata() == meta
	_ = current.Close()
	if same && fill.Commit(time.Now()) {
		c.cacheStores.Add(1)
	}
}

// remoteFreshness handles a conservative subset of shared-cache directives.
// No stale serving, unsupported variation, cookie responses,
// private/no-store/no-cache, or ambiguous origin directives are cacheable.
func remoteFreshness(p connectivity.CachePolicy, h http.Header, started, now time.Time) (time.Time, bool) {
	for _, key := range []string{"Vary", "Set-Cookie", "Pragma", "WWW-Authenticate", "Proxy-Authenticate"} {
		if len(h.Values(key)) != 0 {
			return time.Time{}, false
		}
	}
	for _, v := range h.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			switch strings.ToLower(strings.TrimSpace(token)) {
			case "cache-control", "age", "date", "expires", "vary", "set-cookie":
				return time.Time{}, false
			}
		}
	}
	maxAge, sharedAge := int64(-1), int64(-1)
	seen := map[string]bool{}
	for _, v := range h.Values("Cache-Control") {
		for _, part := range strings.Split(v, ",") {
			key, value, has := strings.Cut(strings.TrimSpace(part), "=")
			key = strings.ToLower(strings.TrimSpace(key))
			if seen[key] {
				return time.Time{}, false
			}
			seen[key] = true
			switch key {
			case "max-age", "s-maxage":
				if !has {
					return time.Time{}, false
				}
				value = strings.TrimSpace(value)
				if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
					value = value[1 : len(value)-1]
				}
				n, ok := cdnNumber(value)
				if !ok {
					return time.Time{}, false
				}
				if key == "max-age" {
					maxAge = n
				} else {
					sharedAge = n
				}
			case "public", "must-revalidate", "proxy-revalidate", "immutable", "no-transform":
				if has {
					return time.Time{}, false
				}
			default:
				return time.Time{}, false
			}
		}
	}
	for _, key := range []string{"Age", "Date", "Expires"} {
		if len(h.Values(key)) > 1 || len(h.Values(key)) == 1 && strings.TrimSpace(h.Get(key)) == "" {
			return time.Time{}, false
		}
	}
	date := now
	if v := h.Get("Date"); v != "" {
		parsed, err := http.ParseTime(v)
		if err != nil {
			return time.Time{}, false
		}
		date = parsed
	}
	ttl := time.Duration(p.DefaultTTLSeconds) * time.Second
	capTTL := time.Duration(p.MaxTTLSeconds) * time.Second
	if sharedAge >= 0 {
		maxAge = sharedAge
	}
	if maxAge >= 0 {
		ttl = time.Duration(min(maxAge, int64(p.MaxTTLSeconds))) * time.Second
	} else if v := h.Get("Expires"); v != "" {
		expires, err := http.ParseTime(v)
		if err != nil {
			return time.Time{}, false
		}
		ttl = min(expires.Sub(date), capTTL)
	}
	ttl = min(ttl, capTTL)
	if ttl <= 0 {
		return time.Time{}, false
	}
	age := max(time.Duration(0), now.Sub(date))
	if v := h.Get("Age"); v != "" {
		n, ok := cdnNumber(v)
		if !ok || n >= int64(p.MaxTTLSeconds) {
			return time.Time{}, false
		}
		age = max(age, time.Duration(n)*time.Second)
	}
	delay := max(time.Duration(0), now.Sub(started))
	if age >= ttl || delay >= ttl-age {
		return time.Time{}, false
	}
	return now.Add(ttl - age - delay), true
}

func cacheHeader(h http.Header) cdncache.Metadata {
	return cdncache.Metadata{ContentType: h.Get("Content-Type"), ETag: h.Get("ETag"), LastModified: h.Get("Last-Modified"), AcceptRanges: h.Get("Accept-Ranges"), Disposition: h.Get("Content-Disposition")}
}

// Only an explicit, fresh 304 with the exact strong validator can extend
// a previously eligible body. Otherwise discard it and fetch live.
func (c *CDN) revalidateRemote(ctx context.Context, lease runtime.HTTPLease, src runtime.PreparedCDNSource, name string, cache *cdncache.Cache, stale *cdncache.Handle) (bool, error) {
	route, ok := runtime.AdmittedRoute(ctx)
	if !ok || !route.MethodAllowed("HEAD") {
		return false, nil
	}
	tag := cdnDecodeTag(cdnTagPrefix(lease, src), stale.Metadata().ETag)
	weak, _, valid := cdnTagParts(tag)
	if !valid || weak != "" {
		return false, nil
	}
	headers := make(http.Header)
	headers.Set("If-None-Match", tag)
	started := time.Now()
	resp, err := src.Fetch(ctx, lease, rangeOutbound("HEAD", name, headers))
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 304 {
		switch resp.StatusCode {
		case 200, 404, 405, 412, 501:
			return false, nil
		default:
			return false, cdncache.ErrUnavailable
		}
	}
	safe := copyHeaders(resp.Header, nil, []string{"ETag", "Content-Encoding", "Content-Range"}, true)
	if len(safe.Values("ETag")) != 1 || safe.Get("ETag") != tag || resp.Header.Get("Content-Range") != "" || resp.Uncompressed || len(resp.Trailer) > 0 || resp.Header.Get("Content-Encoding") != "" && !strings.EqualFold(resp.Header.Get("Content-Encoding"), "identity") {
		return false, nil
	}
	// A missing freshness directive is not proof that the old lifetime may
	// be extended. Normal retrieval handles origins that omit it on 304.
	if len(resp.Header.Values("Cache-Control")) == 0 && len(resp.Header.Values("Expires")) == 0 {
		return false, nil
	}
	now := time.Now()
	expires, valid := remoteFreshness(*c.prepared.CachePolicy, resp.Header, started, now)
	if !valid || c.prepared.Check(ctx, lease) != nil {
		return false, nil
	}
	return cache.Refresh(stale, expires, now), nil
}

// Remote cache hits still require the pinned desired revision and admission.
// Use only sanitized representation headers and preserve no-store downstream.
func (c *CDN) serveRemoteHit(w http.ResponseWriter, r *http.Request, lease runtime.HTTPLease, h *cdncache.Handle, cancel context.CancelCauseFunc, idle time.Duration, obs *observation, reject func(int, string)) {
	ctx := r.Context()
	if err := c.prepared.Check(ctx, lease); err != nil {
		reject(503, "source_unavailable")
		return
	}
	if h.Size() > c.prepared.Settings.MaxResponseBytes {
		reject(413, "cdn_response_too_large")
		return
	}
	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(nextDeadline(ctx, idle)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		reject(503, "response_unavailable")
		return
	}
	m := h.Metadata()
	headers := w.Header()
	headers.Set("Cache-Control", "no-store")
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	for key, value := range map[string]string{"Content-Type": m.ContentType, "ETag": m.ETag, "Last-Modified": m.LastModified, "Accept-Ranges": m.AcceptRanges, "Content-Disposition": m.Disposition} {
		if value != "" {
			headers.Set(key, value)
		}
	}
	headers.Set("Content-Length", strconv.FormatInt(h.Size(), 10))
	c.cacheHits.Add(1)
	obs.status = 200
	w.WriteHeader(200)
	if err := copyResponse(ctx, cancel, rc, w, io.NewSectionReader(h, 0, h.Size()), c.prepared.Settings.MaxResponseBytes, h.Size(), idle, false, &obs.m.responseBytes); err != nil {
		obs.abort(err, ctx)
		panic(http.ErrAbortHandler)
	}
	obs.complete()
}
