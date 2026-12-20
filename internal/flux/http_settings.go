package flux

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

const HTTPProxyType = "http-proxy"
const APIRelayType = "api-relay"

func IsHTTPType(kind string) bool { return kind == HTTPProxyType || kind == APIRelayType }

var ErrHTTPSettings = errors.New("invalid HTTP Flux settings")
var httpToken = regexp.MustCompile("^[A-Za-z0-9!#$&'*+.^_~|-]{1,64}$")

// HTTPSettings is a configuration contract only. It does not grant network
// access, authorize a caller, resolve a secret or enable a capability.
type HTTPSettings struct {
	UpstreamID                   string   `json:"upstream_id"`
	Methods                      []string `json:"methods"`
	PathMode                     string   `json:"path_mode"`
	UpstreamPath                 string   `json:"upstream_path,omitempty"`
	QueryMode                    string   `json:"query_mode"`
	QueryAllowlist               []string `json:"query_allowlist,omitempty"`
	RequestHeaderAllowlist       []string `json:"request_header_allowlist,omitempty"`
	ResponseHeaderAllowlist      []string `json:"response_header_allowlist,omitempty"`
	AuthMode                     string   `json:"auth_mode"`
	AuthRef                      string   `json:"auth_ref,omitempty"`
	LocationMode                 string   `json:"location_mode"`
	ForwardedHeaders             bool     `json:"forwarded_headers"`
	AuthHeader                   string   `json:"auth_header,omitempty"`
	MaxRequestBytes              int64    `json:"max_request_bytes"`
	MaxResponseBytes             int64    `json:"max_response_bytes"`
	Streaming                    bool     `json:"streaming"`
	ConnectTimeoutSeconds        int      `json:"connect_timeout_seconds"`
	ResponseHeaderTimeoutSeconds int      `json:"response_header_timeout_seconds"`
	RequestIdleSeconds           int      `json:"request_idle_seconds"`
	ResponseIdleSeconds          int      `json:"response_idle_seconds"`
	MaxDurationSeconds           int      `json:"max_duration_seconds"`
	MaxConcurrentRequests        int      `json:"max_concurrent_requests"`
}

// HTTPSettingsFor validates a closed, exact-key JSON object. Duplicate keys,
// explicit null, unknown fields and arbitrary credential/header values cannot
// be accepted. Defaults are applied only to omitted settings.
func HTTPSettingsFor(d Definition) (HTTPSettings, error) {
	s := HTTPSettings{
		Methods: []string{"GET", "HEAD"}, PathMode: "preserve", QueryMode: "preserve",
		AuthMode: "none", LocationMode: "safe-relative", MaxRequestBytes: 1 << 20, MaxResponseBytes: 64 << 20,
		ConnectTimeoutSeconds: 5, ResponseHeaderTimeoutSeconds: 15,
		RequestIdleSeconds: 30, ResponseIdleSeconds: 60, MaxDurationSeconds: 300,
		MaxConcurrentRequests: 16,
	}
	if !IsHTTPType(d.Type) || d.Validate() != nil || d.Runtime != Embedded ||
		d.PolicyRef != "" || !PinnedPipelines(d) ||
		len(d.Settings) == 0 || len(d.Settings) > 16<<10 {
		return s, ErrHTTPSettings
	}
	if d.Type == APIRelayType {
		s.Methods = nil
		s.PathMode = "fixed"
		s.QueryMode = "none"
	}

	fields := map[string]any{
		"upstream_id": &s.UpstreamID, "methods": &s.Methods, "path_mode": &s.PathMode,
		"upstream_path": &s.UpstreamPath, "query_mode": &s.QueryMode, "query_allowlist": &s.QueryAllowlist,
		"request_header_allowlist": &s.RequestHeaderAllowlist, "response_header_allowlist": &s.ResponseHeaderAllowlist,
		"location_mode": &s.LocationMode, "forwarded_headers": &s.ForwardedHeaders,
		"auth_mode": &s.AuthMode, "auth_ref": &s.AuthRef, "auth_header": &s.AuthHeader,
		"max_request_bytes": &s.MaxRequestBytes, "max_response_bytes": &s.MaxResponseBytes,
		"streaming": &s.Streaming, "connect_timeout_seconds": &s.ConnectTimeoutSeconds,
		"response_header_timeout_seconds": &s.ResponseHeaderTimeoutSeconds,
		"request_idle_seconds":            &s.RequestIdleSeconds, "response_idle_seconds": &s.ResponseIdleSeconds,
		"max_duration_seconds": &s.MaxDurationSeconds, "max_concurrent_requests": &s.MaxConcurrentRequests,
	}
	dec := json.NewDecoder(bytes.NewReader(d.Settings))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return s, ErrHTTPSettings
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return s, ErrHTTPSettings
		}
		key, ok := t.(string)
		if !ok || seen[key] || fields[key] == nil {
			return s, ErrHTTPSettings
		}
		seen[key] = true
		var raw json.RawMessage
		if dec.Decode(&raw) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, fields[key]) != nil {
			return s, ErrHTTPSettings
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return s, ErrHTTPSettings
	}
	if dec.Decode(new(any)) != io.EOF {
		return s, ErrHTTPSettings
	}

	if !connectivity.ValidID(s.UpstreamID) || len(d.ResourceRefs) != 1 || d.ResourceRefs[0] != s.UpstreamID {
		return s, ErrHTTPSettings
	}
	if len(s.Methods) == 0 || len(s.Methods) > 7 || !validNames(s.Methods, security.ValidMethod, false) {
		return s, ErrHTTPSettings
	}
	switch s.PathMode {
	case "preserve", "strip-prefix":
		if s.UpstreamPath != "" {
			return s, ErrHTTPSettings
		}
	case "replace-prefix", "fixed":
		if !connectivity.ValidPath(s.UpstreamPath) {
			return s, ErrHTTPSettings
		}
	default:
		return s, ErrHTTPSettings
	}
	switch s.QueryMode {
	case "preserve", "none":
		if len(s.QueryAllowlist) != 0 {
			return s, ErrHTTPSettings
		}
	case "allowlist":
		if len(s.QueryAllowlist) == 0 || !validNames(s.QueryAllowlist, httpToken.MatchString, false) {
			return s, ErrHTTPSettings
		}
	default:
		return s, ErrHTTPSettings
	}
	if !validNames(s.RequestHeaderAllowlist, allowedHeader, true) || !validNames(s.ResponseHeaderAllowlist, allowedHeader, true) {
		return s, ErrHTTPSettings
	}
	switch s.LocationMode {
	case "safe-relative", "strip", "rewrite":
	default:
		return s, ErrHTTPSettings
	}
	switch s.AuthMode {
	case "none":
		if s.AuthRef != "" || s.AuthHeader != "" || (len(d.SecretRefs) != 0 && d.RequestPipeline == "" && d.ResponsePipeline == "") {
			return s, ErrHTTPSettings
		}
	case "basic", "bearer", "api-key":
		if !slices.Contains(d.SecretRefs, s.AuthRef) || ((d.RequestPipeline == "" && d.ResponsePipeline == "") && len(d.SecretRefs) != 1) {
			return s, ErrHTTPSettings
		}
		if s.AuthMode == "api-key" {
			if !authHeader(s.AuthHeader) || slicesContainsFold(s.RequestHeaderAllowlist, s.AuthHeader) || slicesContainsFold(s.ResponseHeaderAllowlist, s.AuthHeader) {
				return s, ErrHTTPSettings
			}
		} else if s.AuthHeader != "" {
			return s, ErrHTTPSettings
		}
	default:
		return s, ErrHTTPSettings
	}
	if s.Streaming && (d.RequestPipeline != "" || d.ResponsePipeline != "") {
		return s, ErrHTTPSettings
	}
	if s.MaxRequestBytes < 1 || s.MaxRequestBytes > 1<<40 || s.MaxResponseBytes < 1 || s.MaxResponseBytes > 1<<40 ||
		s.ConnectTimeoutSeconds < 1 || s.ConnectTimeoutSeconds > 60 ||
		s.ResponseHeaderTimeoutSeconds < 1 || s.ResponseHeaderTimeoutSeconds > 300 ||
		s.RequestIdleSeconds < 1 || s.RequestIdleSeconds > 600 || s.ResponseIdleSeconds < 1 || s.ResponseIdleSeconds > 600 ||
		s.MaxDurationSeconds < 1 || s.MaxDurationSeconds > 86400 || s.MaxConcurrentRequests < 1 || s.MaxConcurrentRequests > 64 {
		return s, ErrHTTPSettings
	}
	return s, nil
}

func validNames(values []string, valid func(string) bool, fold bool) bool {
	if len(values) > 64 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range values {
		if !valid(v) {
			return false
		}
		if fold {
			v = strings.ToLower(v)
		}
		if seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}
func allowedHeader(name string) bool {
	if !httpToken.MatchString(name) {
		return false
	}
	n := strings.ToLower(name)
	switch n {
	case "authorization", "proxy-authorization", "proxy-authenticate", "cookie", "set-cookie", "host", "connection", "proxy-connection", "keep-alive", "transfer-encoding", "content-length", "te", "trailer", "upgrade", "forwarded", "x-real-ip", "x-client-cert", "www-authenticate", "expect", "x-api-key", "api-key", "x-auth-token", "cache-control", "expires", "age", "vary", "refresh", "true-client-ip", "cf-connecting-ip", "x-original-url", "x-rewrite-url", "x-remote-user", "remote-user", "x-forwarded", "x-http-method-override", "x-method-override", "x-http-method", "x-original-host":
		return false
	}
	return !strings.HasPrefix(n, "x-forwarded-") && !strings.HasPrefix(n, "x-conflux-") && !strings.HasPrefix(n, "x-client-") && !strings.HasPrefix(n, "x-authenticated-")
}

func slicesContainsFold(values []string, name string) bool {
	for _, v := range values {
		if strings.EqualFold(v, name) {
			return true
		}
	}
	return false
}

// Auth headers must be dedicated credential fields, never HTTP metadata.
func authHeader(name string) bool {
	n := strings.ToLower(name)
	if n == "x-api-key" || n == "api-key" || n == "x-auth-token" {
		return true
	}
	return allowedHeader(name) && strings.HasPrefix(n, "x-") && !strings.HasPrefix(n, "x-original-") && !strings.HasPrefix(n, "x-rewrite-")
}

// ValidateManagedSettings preserves the historical empty-settings draft
// contract for unavailable capabilities; typed HTTP and direct services may
// carry validated non-empty settings. Legacy opaque definitions remain readable.
func ValidateManagedSettings(d Definition) error {
 if IsNetworkType(d.Type){_,err:=NetworkSettingsFor(d);return err}
 var err error
 d,err=DraftSettingsDefinition(d);if err!=nil{return err}
	if IsFileServiceType(d.Type) && !EmptyFileSettings(d.Settings) {
		_, err := FileSettingsFor(d)
		return err
	}
	if len(d.Settings) == 0 {
		return nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(d.Settings, &fields) == nil && fields != nil && len(fields) == 0 {
		return nil
	}
	if IsHTTPType(d.Type) {
		_, err := HTTPSettingsFor(d)
		return err
	}
	if IsDirectType(d.Type) {
		_, err := DirectSettingsFor(d)
		return err
	}
	if d.Type == CDNType {
		_, err := CDNSettingsFor(d)
		return err
	}
	return ErrHTTPSettings
}
