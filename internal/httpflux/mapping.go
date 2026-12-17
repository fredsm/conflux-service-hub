// Package httpflux implements the shared HTTP forwarding engine. It has
// no access to the database, network dialer, Vault, or arbitrary origins.
package httpflux

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

var errMapping = errors.New("invalid HTTP mapping")

// mappedPath uses the actual admitted route prefix, never untrusted request
// metadata. It does not clean ambiguous paths into a different resource.
func mappedPath(s flux.HTTPSettings, prefix, path string) (string, error) {
	if !connectivity.ValidPath(prefix) || !connectivity.ValidRequestPath(path) {
		return "", errMapping
	}
	suffix := path
	if prefix != "/" {
		if path == prefix {
			suffix = "/"
		} else if strings.HasPrefix(path, prefix+"/") {
			suffix = strings.TrimPrefix(path, prefix)
		} else {
			return "", errMapping
		}
	}
	var target string
	switch s.PathMode {
	case "preserve":
		target = path
	case "strip-prefix":
		target = suffix
	case "replace-prefix":
		if !connectivity.ValidPath(s.UpstreamPath) {
			return "", errMapping
		}
		if s.UpstreamPath == "/" {
			target = suffix
		} else if path == prefix {
			target = s.UpstreamPath
		} else {
			target = s.UpstreamPath + suffix
		}
	case "fixed":
		target = s.UpstreamPath
	default:
		return "", errMapping
	}
	if !connectivity.ValidRequestPath(target) {
		return "", errMapping
	}
	return target, nil
}

// Validate queries even when discarded. Preserve raw encoding and order for
// accepted fields (including duplicate keys). Reject malformed escapes,
// semicolon separators and decoded controls, instead of silently dropping them.
func mappedQuery(s flux.HTTPSettings, raw string) (string, error) {
	if len(raw) > 8192 {
		return "", errMapping
	}
	if raw == "" {
		return "", nil
	}
	parts := strings.Split(raw, "&")
	if len(parts) > 256 {
		return "", errMapping
	}
	accepted := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || strings.Contains(p, ";") {
			return "", errMapping
		}
		key, value, _ := strings.Cut(p, "=")
		k, err := url.QueryUnescape(key)
		if err != nil || k == "" || !safeQueryText(k) {
			return "", errMapping
		}
		v, err := url.QueryUnescape(value)
		if err != nil || !safeQueryText(v) {
			return "", errMapping
		}
		switch s.QueryMode {
		case "preserve":
			accepted = append(accepted, p)
		case "none":
		case "allowlist":
			if slices.Contains(s.QueryAllowlist, k) {
				accepted = append(accepted, p)
			}
		default:
			return "", errMapping
		}
	}
	return strings.Join(accepted, "&"), nil
}
func safeQueryText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}
