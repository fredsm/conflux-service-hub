package httpflux

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

var defaultRequestHeaders = []string{"Accept", "Accept-Encoding", "Accept-Language", "Content-Type", "Content-Encoding", "Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range"}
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
	case "authorization", "proxy-authorization", "proxy-authenticate", "www-authenticate", "cookie", "set-cookie", "host", "connection", "proxy-connection", "keep-alive", "transfer-encoding", "content-length", "te", "trailer", "upgrade", "expect", "forwarded", "x-real-ip", "x-client-cert", "x-conflux", "x-api-key", "api-key", "x-auth-token", "cache-control", "expires", "age", "vary", "refresh":
		return true
	}
	if strings.HasPrefix(n, "x-forwarded-") || strings.HasPrefix(n, "x-conflux-") {
		return true
	}
	// In particular, a client cannot use a response-only Location field to
	// influence a future transformation.
	return !response && n == "location"
}
func safeLocation(v string) bool {
	u, err := url.Parse(v)
	if err != nil || u.IsAbs() || u.Host != "" || u.User != nil || u.Opaque != "" || u.RawPath != "" || u.Fragment != "" || !connectivity.ValidRequestPath(u.Path) || connectivity.ReservedServicePath(u.Path) {
		return false
	}
	return true
}
