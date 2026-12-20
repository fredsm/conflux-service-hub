package flux

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

const (
	TCPProxyType         = "tcp-proxy"
	UDPProxyType         = "udp-proxy"
	HTTPForwardProxyType = "http-forward-proxy"
)

var ErrNetworkSettings = errors.New("invalid network Flux configuration")
var ErrNetworkUnavailable = errors.New("network Flux execution unavailable")

func IsNetworkType(kind string) bool {
	return kind == TCPProxyType || kind == UDPProxyType || kind == HTTPForwardProxyType
}

// NetworkSettings is a draft contract, not an executed capability. Each
// protocol rejects options belonging to the other protocols.
type NetworkSettings struct {
	ListenerID            string `json:"listener_id"`
	EndpointID            string `json:"endpoint_id,omitempty"`
	DestinationPolicyID   string `json:"destination_policy_id"`
	TLSMode               string `json:"tls_mode,omitempty"`
	ConnectTimeoutSeconds int    `json:"connect_timeout_seconds,omitempty"`
	IdleSeconds           int    `json:"idle_seconds"`
	MaxDurationSeconds    int    `json:"max_duration_seconds"`
	MaxSessions           int    `json:"max_sessions"`
	MaxBytesPerSession    int64  `json:"max_bytes_per_session"`
	MaxDatagramBytes      int    `json:"max_datagram_bytes,omitempty"`
	MaxPacketsPerSecond   int    `json:"max_packets_per_second,omitempty"`
	AllowCONNECT          bool   `json:"allow_connect,omitempty"`
 AllowSOCKS5 bool `json:"allow_socks5,omitempty"`
}

func NetworkSettingsFor(d Definition) (NetworkSettings, error) {
	var s NetworkSettings
	if !IsNetworkType(d.Type) || d.Runtime != Embedded || d.Validate() != nil || len(d.SecretRefs) != 0 || d.PolicyRef != "" || d.RequestPipeline != "" || d.ResponsePipeline != "" || len(d.Settings) > 16<<10 {
		return s, ErrNetworkSettings
	}
	// Reject duplicate, null and unknown fields instead of applying last-wins.
	fields := map[string]any{"listener_id": &s.ListenerID, "endpoint_id": &s.EndpointID, "destination_policy_id": &s.DestinationPolicyID, "tls_mode": &s.TLSMode, "connect_timeout_seconds": &s.ConnectTimeoutSeconds, "idle_seconds": &s.IdleSeconds, "max_duration_seconds": &s.MaxDurationSeconds, "max_sessions": &s.MaxSessions, "max_bytes_per_session": &s.MaxBytesPerSession, "max_datagram_bytes": &s.MaxDatagramBytes, "max_packets_per_second": &s.MaxPacketsPerSecond, "allow_connect": &s.AllowCONNECT, "allow_socks5":&s.AllowSOCKS5}
	dec := json.NewDecoder(bytes.NewReader(d.Settings))
	if t, e := dec.Token(); e != nil || t != json.Delim('{') {
		return s, ErrNetworkSettings
	}
	seen := map[string]bool{}
	for dec.More() {
		t, e := dec.Token()
		key, ok := t.(string)
		if e != nil || !ok || seen[key] || fields[key] == nil {
			return s, ErrNetworkSettings
		}
		seen[key] = true
		var raw json.RawMessage
		if dec.Decode(&raw) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, fields[key]) != nil {
			return s, ErrNetworkSettings
		}
	}
	if t, e := dec.Token(); e != nil || t != json.Delim('}') || dec.Decode(new(any)) != io.EOF {
		return s, ErrNetworkSettings
	}
	if !connectivity.ValidID(s.ListenerID) || !connectivity.ValidID(s.DestinationPolicyID) || s.ListenerID == s.DestinationPolicyID ||
		s.IdleSeconds < 1 || s.IdleSeconds > 600 || s.MaxDurationSeconds < s.IdleSeconds || s.MaxDurationSeconds > 86400 ||
		s.MaxSessions < 1 || s.MaxSessions > 64 || s.MaxBytesPerSession < 1 || s.MaxBytesPerSession > 1<<40 {
		return s, ErrNetworkSettings
	}
	refs := map[string]bool{s.ListenerID: true, s.DestinationPolicyID: true}
	if d.Type != HTTPForwardProxyType {
		if !connectivity.ValidID(s.EndpointID) || refs[s.EndpointID] {
			return s, ErrNetworkSettings
		}
		refs[s.EndpointID] = true
	} else if seen["endpoint_id"] {
		return s, ErrNetworkSettings
	}
	if len(d.ResourceRefs) != len(refs) {
		return s, ErrNetworkSettings
	}
	for _, ref := range d.ResourceRefs {
		if !refs[ref] {
			return s, ErrNetworkSettings
		}
		delete(refs, ref)
	}
	switch d.Type {
	case TCPProxyType:
		switch s.TLSMode {
		case "plain", "passthrough", "terminate", "originate", "bridge":
		default:
			return s, ErrNetworkSettings
		}
		if seen["max_datagram_bytes"] || seen["max_packets_per_second"] || seen["allow_connect"] || seen["allow_socks5"] {
			return s, ErrNetworkSettings
		}
	case UDPProxyType:
		if seen["tls_mode"] || seen["allow_connect"] || seen["allow_socks5"] || seen["connect_timeout_seconds"] ||
			s.MaxDatagramBytes < 1 || s.MaxDatagramBytes > 65507 || s.MaxPacketsPerSecond < 1 || s.MaxPacketsPerSecond > 10000 {
			return s, ErrNetworkSettings
		}
	case HTTPForwardProxyType:
		if seen["tls_mode"] || seen["max_datagram_bytes"] || seen["max_packets_per_second"] {
			return s, ErrNetworkSettings
		}
	}
	if d.Type != UDPProxyType && (s.ConnectTimeoutSeconds < 1 || s.ConnectTimeoutSeconds > 60) {
		return s, ErrNetworkSettings
	}
	return s, nil
}
