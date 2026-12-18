package flux

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

const CDNType = "cdn"
const CDNRemote = "remote"

var ErrCDNSettings = errors.New("invalid CDN Flux settings")

// CDNSource maps the relative suffix of an admitted route to an object under
// a registered resource. Local and mounted roots never receive credentials.
type CDNSource struct {
	Kind       string `json:"kind"`
	ResourceID string `json:"resource_id"`
	Prefix     string `json:"prefix,omitempty"`
	AuthMode   string `json:"auth_mode,omitempty"`
	AuthRef    string `json:"auth_ref,omitempty"`
	AuthHeader string `json:"auth_header,omitempty"`
}

// CDNSettings is configuration only. Source order is deterministic; fallback
// is opt-in and only permitted for not-found, never security failures.
type CDNSettings struct {
	Sources                      []CDNSource `json:"sources"`
	FallbackOnNotFound           bool        `json:"fallback_on_not_found"`
	CachePolicyID                string      `json:"cache_policy_id,omitempty"`
	RangeRequests                bool        `json:"range_requests"`
	MaxResponseBytes             int64       `json:"max_response_bytes"`
	MaxConcurrentRequests        int         `json:"max_concurrent_requests"`
	MaxDurationSeconds           int         `json:"max_duration_seconds"`
	ResponseIdleSeconds          int         `json:"response_idle_seconds"`
	ConnectTimeoutSeconds        int         `json:"connect_timeout_seconds"`
	ResponseHeaderTimeoutSeconds int         `json:"response_header_timeout_seconds"`
}

// Exact field names, duplicate keys, unknown fields and nulls are rejected.
// Decode source objects separately, rather than allowing permissive nested JSON.
func decodeCDNFields(raw []byte, fields map[string]any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return ErrCDNSettings
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return ErrCDNSettings
		}
		key, ok := t.(string)
		if !ok || seen[key] || fields[key] == nil {
			return ErrCDNSettings
		}
		seen[key] = true
		var value json.RawMessage
		if dec.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) || json.Unmarshal(value, fields[key]) != nil {
			return ErrCDNSettings
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return ErrCDNSettings
	}
	if dec.Decode(new(any)) != io.EOF {
		return ErrCDNSettings
	}
	return nil
}

func CDNSettingsFor(d Definition) (CDNSettings, error) {
	s := CDNSettings{RangeRequests: true, MaxResponseBytes: 64 << 20, MaxConcurrentRequests: 16,
		MaxDurationSeconds: 300, ResponseIdleSeconds: 60, ConnectTimeoutSeconds: 5, ResponseHeaderTimeoutSeconds: 15}
	if d.Type != CDNType || d.Validate() != nil || d.Runtime != Embedded || d.PolicyRef != "" ||
		d.RequestPipeline != "" || d.ResponsePipeline != "" || d.RequestPipelineRevision != 0 || d.ResponsePipelineRevision != 0 ||
		len(d.Settings) == 0 || len(d.Settings) > 16<<10 {
		return s, ErrCDNSettings
	}
	var sources []json.RawMessage
	if err := decodeCDNFields(d.Settings, map[string]any{
		"sources": &sources, "fallback_on_not_found": &s.FallbackOnNotFound,
		"cache_policy_id": &s.CachePolicyID, "range_requests": &s.RangeRequests,
		"max_response_bytes": &s.MaxResponseBytes, "max_concurrent_requests": &s.MaxConcurrentRequests,
		"max_duration_seconds": &s.MaxDurationSeconds, "response_idle_seconds": &s.ResponseIdleSeconds,
		"connect_timeout_seconds": &s.ConnectTimeoutSeconds, "response_header_timeout_seconds": &s.ResponseHeaderTimeoutSeconds,
	}); err != nil {
		return s, err
	}
	if len(sources) < 1 || len(sources) > 8 || (len(sources) > 1) != s.FallbackOnNotFound {
		return s, ErrCDNSettings
	}
	resources, secrets := map[string]bool{}, map[string]bool{}
	for _, raw := range sources {
		var src CDNSource
		if err := decodeCDNFields(raw, map[string]any{"kind": &src.Kind, "resource_id": &src.ResourceID, "prefix": &src.Prefix,
			"auth_mode": &src.AuthMode, "auth_ref": &src.AuthRef, "auth_header": &src.AuthHeader}); err != nil {
			return s, err
		}
		if !connectivity.ValidID(src.ResourceID) || resources[src.ResourceID] ||
			(src.Prefix != "" && !connectivity.ValidObjectPath(src.Prefix)) {
			return s, ErrCDNSettings
		}
		resources[src.ResourceID] = true
		switch src.Kind {
		case connectivity.StorageLocal, connectivity.StorageMounted:
			if src.AuthMode != "" || src.AuthRef != "" || src.AuthHeader != "" {
				return s, ErrCDNSettings
			}
		case CDNRemote:
			if src.AuthMode == "" {
				src.AuthMode = "none"
			}
			switch src.AuthMode {
			case "none":
				if src.AuthRef != "" || src.AuthHeader != "" {
					return s, ErrCDNSettings
				}
			case "basic", "bearer", "api-key":
				if src.AuthRef == "" {
					return s, ErrCDNSettings
				}
				if src.AuthMode == "api-key" {
					if !authHeader(src.AuthHeader) {
						return s, ErrCDNSettings
					}
				} else if src.AuthHeader != "" {
					return s, ErrCDNSettings
				}
				secrets[src.AuthRef] = true
			default:
				return s, ErrCDNSettings
			}
		default:
			return s, ErrCDNSettings
		}
		s.Sources = append(s.Sources, src)
	}
	if s.CachePolicyID != "" {
		if !connectivity.ValidID(s.CachePolicyID) || resources[s.CachePolicyID] {
			return s, ErrCDNSettings
		}
		resources[s.CachePolicyID] = true
	}
	if !exactCDNRefs(d.ResourceRefs, resources) || !exactCDNRefs(d.SecretRefs, secrets) ||
		s.MaxResponseBytes < 1 || s.MaxResponseBytes > 1<<40 || s.MaxConcurrentRequests < 1 || s.MaxConcurrentRequests > 64 ||
		s.MaxDurationSeconds < 1 || s.MaxDurationSeconds > 86400 || s.ResponseIdleSeconds < 1 || s.ResponseIdleSeconds > 600 ||
		s.ConnectTimeoutSeconds < 1 || s.ConnectTimeoutSeconds > 60 || s.ResponseHeaderTimeoutSeconds < 1 || s.ResponseHeaderTimeoutSeconds > 300 {
		return s, ErrCDNSettings
	}
	return s, nil
}

func exactCDNRefs(refs []string, want map[string]bool) bool {
	if len(refs) != len(want) {
		return false
	}
	for _, ref := range refs {
		if !want[ref] {
			return false
		}
		delete(want, ref)
	}
	return true
}

// ObjectPath maps only an admitted canonical route and request path. The
// result is relative to the selected resource; no percent decoding or path
// cleaning can turn an invalid name into an authorized object.
func (s CDNSource) ObjectPath(routePrefix, requestPath string) (string, error) {
	if !connectivity.ValidPath(routePrefix) || !connectivity.ValidPath(requestPath) {
		return "", ErrCDNSettings
	}
	var suffix string
	if routePrefix == "/" {
		suffix = strings.TrimPrefix(requestPath, "/")
	} else {
		if !strings.HasPrefix(requestPath, routePrefix+"/") {
			return "", ErrCDNSettings
		}
		suffix = strings.TrimPrefix(requestPath, routePrefix+"/")
	}
	if !connectivity.ValidObjectPath(suffix) {
		return "", ErrCDNSettings
	}
	if s.Prefix != "" {
		if !connectivity.ValidObjectPath(s.Prefix) {
			return "", ErrCDNSettings
		}
		suffix = s.Prefix + "/" + suffix
	}
	if !connectivity.ValidObjectPath(suffix) {
		return "", ErrCDNSettings
	}
	return suffix, nil
}

// LocalDelivery is the Stage 7D-7F executable subset. Never silently ignore
// a configured cache, remote source or fallback.
func (s CDNSettings) LocalDelivery() bool {
	return len(s.Sources) == 1 && s.CachePolicyID == "" && !s.FallbackOnNotFound &&
		(s.Sources[0].Kind == connectivity.StorageLocal || s.Sources[0].Kind == connectivity.StorageMounted)
}

// DeliveryEnabled describes the local, remote and hybrid runtime subset.
// Cache policy implementation eligibility is checked by dependency preparation.
func (s CDNSettings) DeliveryEnabled() bool {
	return len(s.Sources) >= 1 && len(s.Sources) <= 8 && (len(s.Sources) > 1) == s.FallbackOnNotFound
}
