package httpflux

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

var defaultRequestHeaders = []string{"Accept", "Accept-Encoding", "Accept-Language", "Content-Type", "Content-Encoding", "Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range"}
var relayRequestHeaders = []string{"Accept", "Accept-Encoding", "Content-Type", "Content-Encoding"}
var defaultResponseHeaders = []string{"Content-Type", "Content-Encoding", "Content-Language", "Content-Disposition", "Content-Range", "Accept-Ranges", "ETag", "Last-Modified", "Location", "Retry-After"}

// Always strip connection-nominated fields, plus credentials, forwarding
// identity, proxy protocol/framing fields and potentially ambient cookies.
// Defaults are conservative; configured lists narrow or extend ordinary
// headers, but cannot override these mandatory restrictions.
func copyHeaders(src http.Header, configured, defaults []string, response bool) http.Header {
	allowed := map[string]bool{}
	if len(configured) == 0 {
		configured = defaults
	}
	for _, name := range configured {
		allowed[strings.ToLower(name)] = true
	}
	nominated := map[string]bool{}
	for name, values := range src {
		if strings.EqualFold(name, "Connection") {
			for _, value := range values {
				for _, part := range strings.Split(value, ",") {
					nominated[strings.ToLower(strings.TrimSpace(part))] = true
				}
			}
		}
	}
	out := make(http.Header)
	for key, values := range src {
		n := strings.ToLower(key)
		if !allowed[n] || nominated[n] || blockedHeader(n, response) {
			continue
		}
		for _, v := range values {
			out.Add(key, v)
		}
	}
	return out
}
func blockedHeader(n string, response bool) bool {
	switch n {
	case "authorization", "proxy-authorization", "proxy-authenticate", "www-authenticate", "cookie", "set-cookie", "host", "connection", "proxy-connection", "keep-alive", "transfer-encoding", "content-length", "te", "trailer", "upgrade", "expect", "forwarded", "x-real-ip", "x-client-cert", "x-conflux", "x-api-key", "api-key", "x-auth-token", "cache-control", "expires", "age", "vary", "refresh", "true-client-ip", "cf-connecting-ip", "x-original-url", "x-rewrite-url", "x-remote-user", "remote-user", "x-forwarded", "x-http-method-override", "x-method-override", "x-http-method", "x-original-host":
		return true
	}
	if strings.HasPrefix(n, "x-forwarded-") || strings.HasPrefix(n, "x-conflux-") || strings.HasPrefix(n, "x-client-") || strings.HasPrefix(n, "x-authenticated-") {
		return true
	}
	// In particular, a client cannot use a response-only Location field to
	// influence a future transformation.
	return !response && n == "location"
}
func validFraming(r *http.Request) bool {
	if r.ContentLength < -1 || len(r.Trailer) > 0 || len(r.Header.Values("Trailer")) > 0 || len(r.Header.Values("Upgrade")) > 0 || len(r.Header.Values("Proxy-Authorization")) > 0 {
		return false
	}
	if len(r.TransferEncoding) > 0 && (len(r.TransferEncoding) != 1 || !strings.EqualFold(r.TransferEncoding[0], "chunked") || r.ContentLength != -1) {
		return false
	}
	if len(r.Header.Values("Transfer-Encoding")) > 0 {
		return false
	}
	if vals := r.Header.Values("Content-Length"); len(vals) > 0 {
		if len(vals) != 1 || len(r.TransferEncoding) > 0 {
			return false
		}
		n, e := strconv.ParseInt(vals[0], 10, 64)
		if e != nil || n < 0 || n != r.ContentLength {
			return false
		}
	}
	for _, v := range r.Header.Values("Connection") {
		for _, p := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(p), "upgrade") {
				return false
			}
		}
	}
	return true
}

// Forwarding identity is opt-in and constructed from the actual connection,
// not from inbound forwarding headers. No identity or token is included.
func addForwarded(h http.Header, r *http.Request, prefix string) {
	if r.TLS == nil {
		return
	}
	h.Set("X-Forwarded-Proto", "https")
	if host, _, e := net.SplitHostPort(r.RemoteAddr); e == nil && net.ParseIP(host) != nil {
		h.Set("X-Forwarded-For", host)
	}
	// Host is already validated by the admitted data-plane handler.
	if r.Host != "" && !strings.ContainsAny(r.Host, " /\\%@?#\t\r\n") {
		h.Set("X-Forwarded-Host", r.Host)
	}
	h.Set("X-Forwarded-Prefix", prefix)
}
func inside(prefix, path string) bool {
	return prefix == "/" || path == prefix || strings.HasPrefix(path, prefix+"/")
}
func redirectLocation(s flux.HTTPSettings, prefix, raw string, request *http.Request) string {
	if s.LocationMode == "strip" {
		return ""
	}
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || u.Opaque != "" || u.RawPath != "" || u.Fragment != "" || !connectivity.ValidRequestPath(u.Path) || connectivity.ReservedServicePath(u.Path) {
		return ""
	}
	if u.IsAbs() || u.Host != "" {
		if s.LocationMode != "rewrite" || request == nil || request.URL == nil || !strings.EqualFold(u.Scheme, request.URL.Scheme) || !strings.EqualFold(u.Host, request.URL.Host) {
			return ""
		}
	}
	path := u.Path
	if s.LocationMode != "rewrite" {
		if s.PathMode != "preserve" || !inside(prefix, path) {
			return ""
		}
	} else {
		switch s.PathMode {
		case "preserve":
			if !inside(prefix, path) {
				return ""
			}
		case "strip-prefix":
			if prefix != "/" {
				path = prefix + path
			}
		case "replace-prefix":
			if !inside(s.UpstreamPath, path) {
				return ""
			}
			suffix := strings.TrimPrefix(path, s.UpstreamPath)
			if s.UpstreamPath == "/" {
				suffix = path
			}
			if prefix == "/" {
				path = "/" + strings.TrimPrefix(suffix, "/")
			} else {
				path = prefix + suffix
			}
		case "fixed":
			if path != s.UpstreamPath {
				return ""
			}
			path = prefix
		default:
			return ""
		}
	}
	if !connectivity.ValidRequestPath(path) || connectivity.ReservedServicePath(path) || !inside(prefix, path) {
		return ""
	}
	q, e := mappedQuery(s, u.RawQuery)
	if e != nil {
		return ""
	}
	return (&url.URL{Path: path, RawQuery: q}).RequestURI()
}
