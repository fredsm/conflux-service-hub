package flux

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"

	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

const DirectHandlerType = "direct-handler"
const TransformType = "transform"

func IsDirectType(kind string) bool { return kind == DirectHandlerType || kind == TransformType }
func PinnedPipelines(d Definition) bool {
	return (d.RequestPipeline == "") == (d.RequestPipelineRevision == 0) && (d.ResponsePipeline == "") == (d.ResponsePipelineRevision == 0)
}

type DirectSettings struct {
	Mode                  string            `json:"mode"`
	Methods               []string          `json:"methods"`
	StaticFormat          processing.Format `json:"static_format,omitempty"`
	StaticBody            string            `json:"static_body,omitempty"`
	MaxRequestBytes       int64             `json:"max_request_bytes"`
	MaxResponseBytes      int64             `json:"max_response_bytes"`
	MaxDurationSeconds    int               `json:"max_duration_seconds"`
	RequestIdleSeconds    int               `json:"request_idle_seconds"`
	ResponseIdleSeconds   int               `json:"response_idle_seconds"`
	MaxConcurrentRequests int               `json:"max_concurrent_requests"`
}

func DirectSettingsFor(d Definition) (DirectSettings, error) {
	s := DirectSettings{Mode: "process", Methods: []string{"POST"}, MaxRequestBytes: 1 << 20, MaxResponseBytes: 1 << 20, MaxDurationSeconds: 30, RequestIdleSeconds: 15, ResponseIdleSeconds: 15, MaxConcurrentRequests: 8}
	if !IsDirectType(d.Type) || d.Validate() != nil || d.Runtime != Embedded || d.PolicyRef != "" || len(d.ResourceRefs) != 0 || (len(d.SecretRefs) != 0 && d.RequestPipeline == "" && d.ResponsePipeline == "") || !PinnedPipelines(d) || len(d.Settings) == 0 || len(d.Settings) > 16<<10 {
		return s, ErrHTTPSettings
	}
	fields := map[string]any{"mode": &s.Mode, "methods": &s.Methods, "static_format": &s.StaticFormat, "static_body": &s.StaticBody, "max_request_bytes": &s.MaxRequestBytes, "max_response_bytes": &s.MaxResponseBytes, "max_duration_seconds": &s.MaxDurationSeconds, "request_idle_seconds": &s.RequestIdleSeconds, "response_idle_seconds": &s.ResponseIdleSeconds, "max_concurrent_requests": &s.MaxConcurrentRequests}
	dec := json.NewDecoder(bytes.NewReader(d.Settings))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return s, ErrHTTPSettings
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		key, ok := t.(string)
		if err != nil || !ok || seen[key] || fields[key] == nil {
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
	if len(s.Methods) == 0 || len(s.Methods) > 7 || !validNames(s.Methods, security.ValidMethod, false) || s.MaxRequestBytes < 1 || s.MaxRequestBytes > processing.MaxPayloadBytes || s.MaxResponseBytes < 1 || s.MaxResponseBytes > processing.MaxPayloadBytes || s.MaxDurationSeconds < 1 || s.MaxDurationSeconds > 300 || s.RequestIdleSeconds < 1 || s.RequestIdleSeconds > 60 || s.ResponseIdleSeconds < 1 || s.ResponseIdleSeconds > 60 || s.MaxConcurrentRequests < 1 || s.MaxConcurrentRequests > 64 {
		return s, ErrHTTPSettings
	}
	switch s.Mode {
	case "process":
		if d.RequestPipeline == "" || s.StaticFormat != "" || s.StaticBody != "" || seen["static_body"] {
			return s, ErrHTTPSettings
		}
	case "static":
		if d.Type != DirectHandlerType || d.RequestPipeline != "" || !seen["static_body"] || s.StaticBody == "" || !utf8.ValidString(s.StaticBody) || len(s.StaticBody) > int(s.MaxResponseBytes) || len(s.StaticBody) > 8192 {
			return s, ErrHTTPSettings
		}
		if s.StaticFormat != processing.JSON && s.StaticFormat != processing.Text || s.StaticFormat == processing.JSON && !json.Valid([]byte(s.StaticBody)) {
			return s, ErrHTTPSettings
		}
	default:
		return s, ErrHTTPSettings
	}
	return s, nil
}
