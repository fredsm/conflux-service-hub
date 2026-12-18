package httpflux

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/cdncache"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
)

func cdnTagPrefix(lease runtime.HTTPLease, src runtime.PreparedCDNSource) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:%d", lease.FluxID, lease.Revision, src.ID, src.Revision)))
	return fmt.Sprintf("c%x.", sum)
}
func cdnTagParts(tag string) (weak, opaque string, ok bool) {
	if strings.HasPrefix(tag, "W/") {
		weak = "W/"
		tag = tag[2:]
	}
	if len(tag) < 2 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return "", "", false
	}
	opaque = tag[1 : len(tag)-1]
	for _, b := range []byte(opaque) {
		if b < 0x21 || b == 0x22 || b == 0x7f {
			return "", "", false
		}
	}
	return weak, opaque, true
}
func cdnEncodeTag(prefix, tag string) string {
	weak, value, ok := cdnTagParts(tag)
	if !ok {
		return ""
	}
	return weak + "\"" + prefix + base64.RawURLEncoding.EncodeToString([]byte(value)) + "\""
}
func cdnDecodeTag(prefix, tag string) string {
	weak, value, ok := cdnTagParts(tag)
	if !ok || !strings.HasPrefix(value, prefix) {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, prefix))
	if err != nil {
		return ""
	}
	result := weak + "\"" + string(raw) + "\""
	if _, _, ok = cdnTagParts(result); !ok {
		return ""
	}
	return result
}
func cdnTranslateTags(prefix, value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "*" {
		return "*", true
	}
	if value == "" || len(value) > 4096 {
		return "", false
	}
	var out []string
	for {
		start := 0
		if strings.HasPrefix(value, "W/") {
			start = 2
		}
		if len(value) <= start || value[start] != '"' {
			return "", false
		}
		end := strings.IndexByte(value[start+1:], '"')
		if end < 0 {
			return "", false
		}
		end += start + 2
		tag := value[:end]
		if _, _, ok := cdnTagParts(tag); !ok {
			return "", false
		}
		if t := cdnDecodeTag(prefix, tag); t != "" {
			out = append(out, t)
		}
		value = strings.TrimSpace(value[end:])
		if value == "" {
			break
		}
		if value[0] != ',' {
			return "", false
		}
		value = strings.TrimSpace(value[1:])
	}
	return strings.Join(out, ", "), true
}
func cdnNumber(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	for _, b := range []byte(s) {
		if b < '0' || b > '9' {
			return 0, false
		}
	}
	n, e := strconv.ParseInt(s, 10, 64)
	return n, e == nil
}

type cdnRange struct {
	first, last int64
	suffix      bool
}

func parseCDNRange(v string) (cdnRange, bool) {
	if !strings.HasPrefix(v, "bytes=") {
		return cdnRange{}, false
	}
	a, b, ok := strings.Cut(strings.TrimPrefix(v, "bytes="), "-")
	if !ok {
		return cdnRange{}, false
	}
	if a == "" {
		n, ok := cdnNumber(b)
		return cdnRange{first: n, suffix: true}, ok && n > 0
	}
	first, ok := cdnNumber(a)
	if !ok {
		return cdnRange{}, false
	}
	last := int64(-1)
	if b != "" {
		last, ok = cdnNumber(b)
		if !ok || last < first {
			return cdnRange{}, false
		}
	}
	return cdnRange{first: first, last: last}, true
}
func (q cdnRange) bounds(total int64) (int64, int64, bool) {
	if total <= 0 {
		return 0, 0, false
	}
	if q.suffix {
		return max(0, total-q.first), total - 1, true
	}
	if q.first >= total {
		return 0, 0, false
	}
	last := q.last
	if last < 0 || last >= total {
		last = total - 1
	}
	return q.first, last, true
}
func cdnPartial(value string, q cdnRange) (int64, bool) {
	if !strings.HasPrefix(value, "bytes ") {
		return 0, false
	}
	span, totalString, ok := strings.Cut(strings.TrimPrefix(value, "bytes "), "/")
	if !ok {
		return 0, false
	}
	a, b, ok := strings.Cut(span, "-")
	if !ok {
		return 0, false
	}
	first, x := cdnNumber(a)
	last, y := cdnNumber(b)
	total, z := cdnNumber(totalString)
	wantFirst, wantLast, valid := q.bounds(total)
	if !x || !y || !z || !valid || first != wantFirst || last != wantLast {
		return 0, false
	}
	return last - first + 1, true
}

// serveRemote reports a miss only for an actual origin 404 before any
// downstream headers have been sent. Other failures cannot fall back.
func (c *CDN) serveRemote(w http.ResponseWriter, r *http.Request, lease runtime.HTTPLease, src runtime.PreparedCDNSource, name string, cacheAllowed bool, epoch uint64, cancel context.CancelCauseFunc, idle time.Duration, obs *observation, reject func(int, string)) bool {
	ctx := r.Context()
	cache := c.cache.Load()
	var key cdncache.Key
	if cache != nil {
		if src.Cacheable && cacheAllowed {
			key = c.cacheKey(lease, src, name, "")
			if hit := cache.Lookup(key, time.Now()); hit != nil {
				defer hit.Close()
				c.serveRemoteHit(w, r, lease, hit, cancel, idle, obs, reject)
				return false
			}
			c.cacheMisses.Add(1)
			if stale := cache.LookupStale(key, time.Now()); stale != nil {
				refreshed, err := c.revalidateRemote(ctx, lease, src, name, cache, stale)
				if refreshed {
					defer stale.Close()
					c.cacheRevalidations.Add(1)
					c.serveRemoteHit(w, r, lease, stale, cancel, idle, obs, reject)
					return false
				}
				cache.Discard(stale)
				stale.Close()
				if err != nil {
					if ctx.Err() != nil {
						reject(504, "response_timeout")
					} else {
						reject(502, "origin_unavailable")
					}
					return false
				}
			}
		} else {
			c.cacheBypasses.Add(1)
			cache = nil
		}
	}
	outbound := &http.Request{Method: r.Method, URL: &url.URL{Path: "/" + name}, Header: copyHeaders(r.Header, nil, []string{"Range", "If-Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"}, false)}
	prefix := cdnTagPrefix(lease, src)
	force412 := false
	for _, key := range []string{"If-Match", "If-None-Match"} {
		if vs := outbound.Header.Values(key); len(vs) > 0 {
			translated, ok := cdnTranslateTags(prefix, strings.Join(vs, ","))
			if !ok {
				reject(400, "invalid_validator")
				return false
			}
			outbound.Header.Del(key)
			if translated != "" {
				outbound.Header.Set(key, translated)
			} else if key == "If-Match" {
				force412 = true
			}
			if key == "If-None-Match" {
				outbound.Header.Del("If-Modified-Since")
			}
		}
	}
	if v := outbound.Header.Get("If-Range"); v != "" {
		if _, err := http.ParseTime(v); err != nil {
			tag := cdnDecodeTag(prefix, v)
			if tag == "" || strings.HasPrefix(tag, "W/") {
				outbound.Header.Del("Range")
				outbound.Header.Del("If-Range")
			} else {
				outbound.Header.Set("If-Range", tag)
			}
		}
	}
	var wanted cdnRange
	ranged := outbound.Header.Get("Range") != ""
	if ranged {
		var ok bool
		wanted, ok = parseCDNRange(outbound.Header.Get("Range"))
		if !ok {
			reject(400, "invalid_remote_range")
			return false
		}
	}
	started := time.Now()
	resp, err := src.Fetch(ctx, lease, outbound)
	if err != nil {
		if ctx.Err() != nil {
			reject(504, "response_timeout")
		} else {
			reject(502, "origin_unavailable")
		}
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return true
	}
	if force412 && (resp.StatusCode == 200 || resp.StatusCode == 206 || resp.StatusCode == 304 || resp.StatusCode == 412 || resp.StatusCode == 416) {
		reject(412, "precondition_failed")
		return false
	}
	if resp.StatusCode == 412 {
		reject(412, "precondition_failed")
		return false
	}
	headers := copyHeaders(resp.Header, nil, []string{"Content-Type", "Content-Range", "Accept-Ranges", "ETag", "Last-Modified", "Content-Encoding"}, true)
	invalid := func() bool { reject(502, "invalid_origin_response"); return false }
	for _, key := range []string{"Content-Type", "Content-Range", "Accept-Ranges", "ETag", "Last-Modified", "Content-Encoding"} {
		if len(resp.Header.Values(key)) > 1 || len(resp.Header.Values(key)) != len(headers.Values(key)) {
			return invalid()
		}
	}
	if coding := headers.Get("Content-Encoding"); coding != "" && !strings.EqualFold(coding, "identity") {
		return invalid()
	}
	if resp.Uncompressed || len(resp.Trailer) > 0 {
		return invalid()
	}
	expected := resp.ContentLength
	switch resp.StatusCode {
	case 200:
		if headers.Get("Content-Range") != "" {
			return invalid()
		}
	case 206:
		n, ok := cdnPartial(headers.Get("Content-Range"), wanted)
		if !ranged || !ok || expected >= 0 && expected != n {
			return invalid()
		}
		expected = n
	case 304:
		if outbound.Header.Get("If-None-Match") == "" && outbound.Header.Get("If-Modified-Since") == "" {
			return invalid()
		}
		if headers.Get("Content-Range") != "" {
			return invalid()
		}
	case 416:
		total, ok := cdnNumber(strings.TrimPrefix(headers.Get("Content-Range"), "bytes */"))
		_, _, satisfiable := wanted.bounds(total)
		if !ranged || !strings.HasPrefix(headers.Get("Content-Range"), "bytes */") || !ok || satisfiable {
			return invalid()
		}
		w.Header().Set("Content-Range", headers.Get("Content-Range"))
		reject(416, "range_not_satisfiable")
		return false
	default:
		reject(502, "origin_rejected")
		return false
	}
	body := r.Method != "HEAD" && resp.StatusCode != 304
	if body && expected > c.prepared.Settings.MaxResponseBytes {
		reject(413, "cdn_response_too_large")
		return false
	}
	media := "application/octet-stream"
	if v := headers.Get("Content-Type"); v != "" {
		typ, params, e := mime.ParseMediaType(v)
		if e != nil {
			return invalid()
		}
		media = mime.FormatMediaType(typ, params)
	}
	if ctx.Err() != nil {
		reject(504, "response_timeout")
		return false
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Content-Type", media)
	if (!strings.HasPrefix(media, "image/") || strings.HasPrefix(media, "image/svg")) && !strings.HasPrefix(media, "audio/") && !strings.HasPrefix(media, "video/") {
		h.Set("Content-Disposition", "attachment")
	}
	if etag := cdnEncodeTag(prefix, headers.Get("ETag")); etag != "" {
		h.Set("ETag", etag)
	}
	if v := headers.Get("Last-Modified"); v != "" {
		if _, err := http.ParseTime(v); err == nil {
			h.Set("Last-Modified", v)
		}
	}
	if c.prepared.Settings.RangeRequests && strings.EqualFold(headers.Get("Accept-Ranges"), "bytes") {
		h.Set("Accept-Ranges", "bytes")
	} else {
		h.Set("Accept-Ranges", "none")
	}
	if resp.StatusCode == 206 {
		h.Set("Content-Range", headers.Get("Content-Range"))
	}
	if expected >= 0 && resp.StatusCode != 304 {
		h.Set("Content-Length", strconv.FormatInt(expected, 10))
	}
	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(nextDeadline(ctx, idle)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		for _, key := range []string{"Content-Length", "Content-Range", "Content-Disposition", "ETag", "Last-Modified", "Accept-Ranges"} {
			h.Del(key)
		}
		reject(503, "response_unavailable")
		return false
	}
	obs.status = resp.StatusCode
	w.WriteHeader(resp.StatusCode)
	if body {
		var fill *cdncache.Fill
		if cache != nil && resp.StatusCode == 200 && expected >= 0 {
			now := time.Now()
			if expires, ok := remoteFreshness(*c.prepared.CachePolicy, resp.Header, started, now); ok {
				meta := cacheHeader(h)
				weak, _, valid := cdnTagParts(meta.ETag)
				meta.Revalidate = valid && weak == ""
				fill = cache.BeginAt(key, expected, meta, expires, now, epoch)
			}
		}
		defer fill.Abort()
		err = copyResponse(ctx, cancel, rc, w, fill.Reader(resp.Body), c.prepared.Settings.MaxResponseBytes, expected, idle, false, &obs.m.responseBytes)
		if err != nil {
			obs.abort(err, ctx)
			panic(http.ErrAbortHandler)
		}
		if len(resp.Trailer) > 0 {
			obs.abort(context.Canceled, ctx)
			panic(http.ErrAbortHandler)
		}
		// A complete body, clean framing and still-current desired revision
		// are required before making the entry visible to any later request.
		if fill != nil && ctx.Err() == nil && c.prepared.Check(ctx, lease) == nil && fill.Commit(time.Now()) {
			c.cacheStores.Add(1)
		}
	}
	obs.complete()
	return false
}
