package dataplane

import "github.com/fredsm/conflux-service-hub/internal/connectivity"

// Read-only deployment selections, not registry policy or a network probe.
// Never report a configured listener as running; its observed Status is
// authoritative. An absent upstream selection means conventional outbound.
type HTTP3PreviewStatus struct {
	Inbound                 map[string]string                        `json:"inbound,omitempty"`
	Outbound                map[string]connectivity.HTTPUpstreamMode `json:"outbound,omitempty"`
	TLSVersion              string                                   `json:"tls_version"`
	ALPN                    string                                   `json:"alpn"`
	ListenerLimit           int                                      `json:"listener_limit"`
	UpstreamLimit           int                                      `json:"upstream_limit"`
	ConnectionsPerListener  int                                      `json:"connections_per_listener"`
	StreamsPerConnection    int64                                    `json:"streams_per_connection"`
	PacketsPerSecond        int                                      `json:"packets_per_second"`
	OutboundConnectionLimit int                                      `json:"outbound_connection_limit"`
}

func (m *Manager) http3StatusLocked() HTTP3PreviewStatus {
	s := HTTP3PreviewStatus{TLSVersion: "1.3", ALPN: "h3", ListenerLimit: maxHTTP3PreviewListeners, UpstreamLimit: maxHTTP3PreviewUpstreams, ConnectionsPerListener: http3PreviewConnections, StreamsPerConnection: http3PreviewStreams, PacketsPerSecond: http3PreviewPacketsPerSecond, OutboundConnectionLimit: maxHTTP3PreviewUpstreams}
	if len(m.http3Preview) > 0 {
		s.Inbound = make(map[string]string, len(m.http3Preview))
		for id, addr := range m.http3Preview {
			s.Inbound[id] = addr
		}
	}
	if len(m.http3Upstreams) > 0 {
		s.Outbound = make(map[string]connectivity.HTTPUpstreamMode, len(m.http3Upstreams))
		for id, mode := range m.http3Upstreams {
			s.Outbound[id] = mode
		}
	}
	return s
}
