package dataplane

import (
	"github.com/fredsm/conflux-service-hub/internal/netbudget"
	"github.com/fredsm/conflux-service-hub/internal/netguard"
	"sort"
	"sync/atomic"
 "github.com/fredsm/conflux-service-hub/internal/reliability"
	"time"
)

// All counters are process-local and bounded by the registered listeners.
// No per-client, URL, host, credential, request payload or raw error labels.
type listenerCounters struct {
	requests, admitted, dispatched                                                                  atomic.Uint64
	invalid, authDenied, policyDenied, noRoute, unavailable                                         atomic.Uint64
	activeRequests, peakRequests                                                                    atomic.Uint64
	connections, activeConnections, peakConnections                                                 atomic.Uint64
	tlsGuardRejected                                                                                atomic.Uint64
	quicPacketRejected, quicPathPacketRejected, quicPathRejected, quicHandshakeRejected, quicRequestRejected atomic.Uint64
 quicConnections, quicActiveConnections, quicPeakConnections atomic.Uint64
 quicHandshakeValidated, quicHandshakeIncomplete atomic.Uint64
 quicRequests, quicActiveStreams, quicPeakStreams atomic.Uint64
 quicPacketsRead, quicPacketsWritten, quicBytesRead, quicBytesWritten atomic.Uint64
	abuseRejected, policyRecheckDenied, destinationDialFailed, udpAmplificationRejected             atomic.Uint64
	tcpOut, tcpIn                                                                                   atomic.Uint64
	forwardOut, forwardIn                                                                           atomic.Uint64
	udpPacketsOut, udpPacketsIn, udpBytesOut, udpBytesIn, udpDrops, udpSessions, udpActive, udpPeak atomic.Uint64
}

type ListenerCounters struct {
 QUICConnections uint64 `json:"quic_connections,omitempty"`
 QUICActiveConnections uint64 `json:"quic_active_connections,omitempty"`
 QUICPeakConnections uint64 `json:"quic_peak_connections,omitempty"`
 QUICHandshakeValidated uint64 `json:"quic_handshake_validated,omitempty"`
 QUICHandshakeIncomplete uint64 `json:"quic_handshake_incomplete,omitempty"`
 QUICRequests uint64 `json:"quic_requests,omitempty"`
 QUICActiveStreams uint64 `json:"quic_active_streams,omitempty"`
 QUICPeakStreams uint64 `json:"quic_peak_streams,omitempty"`
 QUICPacketsRead uint64 `json:"quic_packets_read,omitempty"`
 QUICPacketsWritten uint64 `json:"quic_packets_written,omitempty"`
 QUICBytesRead uint64 `json:"quic_bytes_read,omitempty"`
 QUICBytesWritten uint64 `json:"quic_bytes_written,omitempty"`
	Requests                  uint64 `json:"requests"`
	AbuseRejected             uint64 `json:"abuse_rejected"`
	PolicyRecheckDenied       uint64 `json:"policy_recheck_denied"`
	DestinationDialFailed     uint64 `json:"destination_dial_failed"`
	UDPAmplificationRejected  uint64 `json:"udp_amplification_rejected"`
	Admitted                  uint64 `json:"admitted"`
	Dispatched                uint64 `json:"dispatched"`
	InvalidRequests           uint64 `json:"invalid_requests"`
	AuthenticationDenied      uint64 `json:"authentication_denied"`
	PolicyDenied              uint64 `json:"policy_denied"`
	NoRoute                   uint64 `json:"no_route"`
	Unavailable               uint64 `json:"unavailable"`
	ActiveRequests            uint64 `json:"active_requests"`
	PeakRequests              uint64 `json:"peak_requests"`
	Connections               uint64 `json:"connections"`
	ActiveConnections         uint64 `json:"active_connections"`
	PeakConnections           uint64 `json:"peak_connections"`
	TLSGuardRejected          uint64 `json:"tls_guard_rejected"`
	QUICPacketRejected uint64 `json:"quic_packet_rejected,omitempty"`
	QUICPathPacketRejected uint64 `json:"quic_path_packet_rejected,omitempty"`
	QUICPathRejected uint64 `json:"quic_path_rejected,omitempty"`
	QUICHandshakeRejected uint64 `json:"quic_handshake_rejected,omitempty"`
	QUICRequestRejected uint64 `json:"quic_request_rejected,omitempty"`
	TCPBytesToDestination     uint64 `json:"tcp_bytes_to_destination"`
	TCPBytesToClient          uint64 `json:"tcp_bytes_to_client"`
	ForwardBytesToDestination uint64 `json:"forward_bytes_to_destination"`
	ForwardBytesToClient      uint64 `json:"forward_bytes_to_client"`
	UDPPacketsToDestination   uint64 `json:"udp_packets_to_destination"`
	UDPPacketsToClient        uint64 `json:"udp_packets_to_client"`
	UDPBytesToDestination     uint64 `json:"udp_bytes_to_destination"`
	UDPBytesToClient          uint64 `json:"udp_bytes_to_client"`
	UDPDropped                uint64 `json:"udp_dropped"`
	UDPSessions               uint64 `json:"udp_sessions"`
	UDPActiveSessions         uint64 `json:"udp_active_sessions"`
	UDPPeakSessions           uint64 `json:"udp_peak_sessions"`
}

func peak(active, high *atomic.Uint64) {
	n := active.Add(1)
	for previous := high.Load(); n > previous; previous = high.Load() {
		if high.CompareAndSwap(previous, n) {
			break
		}
	}
}
func dec(active *atomic.Uint64) { active.Add(^uint64(0)) }
func (c *listenerCounters) beginRequest() {
	c.requests.Add(1)
	peak(&c.activeRequests, &c.peakRequests)
}
func (c *listenerCounters) beginConnection() {
	c.connections.Add(1)
	peak(&c.activeConnections, &c.peakConnections)
}
func (c *listenerCounters) rejected(code string) {
	switch code {
	case "authentication_required":
		c.authDenied.Add(1)
	case "permission_denied":
		c.policyDenied.Add(1)
	case "route_not_found":
		c.noRoute.Add(1)
	case "unavailable", "flux_unavailable", "overloaded":
		c.unavailable.Add(1)
	default:
		c.invalid.Add(1)
	}
}
func (c *listenerCounters) snapshot() ListenerCounters {
	if c == nil {
		return ListenerCounters{}
	}
	return ListenerCounters{
 QUICConnections:c.quicConnections.Load(),
 QUICActiveConnections:c.quicActiveConnections.Load(),
 QUICPeakConnections:c.quicPeakConnections.Load(),
 QUICHandshakeValidated:c.quicHandshakeValidated.Load(),
 QUICHandshakeIncomplete:c.quicHandshakeIncomplete.Load(),
 QUICRequests:c.quicRequests.Load(),
 QUICActiveStreams:c.quicActiveStreams.Load(),
 QUICPeakStreams:c.quicPeakStreams.Load(),
 QUICPacketsRead:c.quicPacketsRead.Load(),
 QUICPacketsWritten:c.quicPacketsWritten.Load(),
 QUICBytesRead:c.quicBytesRead.Load(),
 QUICBytesWritten:c.quicBytesWritten.Load(),
		QUICPacketRejected:c.quicPacketRejected.Load(), QUICPathPacketRejected:c.quicPathPacketRejected.Load(), QUICPathRejected:c.quicPathRejected.Load(), QUICHandshakeRejected:c.quicHandshakeRejected.Load(), QUICRequestRejected:c.quicRequestRejected.Load(),
		AbuseRejected: c.abuseRejected.Load(), PolicyRecheckDenied: c.policyRecheckDenied.Load(), DestinationDialFailed: c.destinationDialFailed.Load(), UDPAmplificationRejected: c.udpAmplificationRejected.Load(), Requests: c.requests.Load(), Admitted: c.admitted.Load(), Dispatched: c.dispatched.Load(), InvalidRequests: c.invalid.Load(),
		AuthenticationDenied: c.authDenied.Load(), PolicyDenied: c.policyDenied.Load(), NoRoute: c.noRoute.Load(), Unavailable: c.unavailable.Load(),
		ActiveRequests: c.activeRequests.Load(), PeakRequests: c.peakRequests.Load(), Connections: c.connections.Load(), ActiveConnections: c.activeConnections.Load(),
		PeakConnections: c.peakConnections.Load(), TLSGuardRejected: c.tlsGuardRejected.Load(), TCPBytesToDestination: c.tcpOut.Load(), TCPBytesToClient: c.tcpIn.Load(), ForwardBytesToDestination: c.forwardOut.Load(), ForwardBytesToClient: c.forwardIn.Load(),
		UDPPacketsToDestination: c.udpPacketsOut.Load(), UDPPacketsToClient: c.udpPacketsIn.Load(), UDPBytesToDestination: c.udpBytesOut.Load(), UDPBytesToClient: c.udpBytesIn.Load(), UDPDropped: c.udpDrops.Load(), UDPSessions: c.udpSessions.Load(), UDPActiveSessions: c.udpActive.Load(), UDPPeakSessions: c.udpPeak.Load(),
	}
}

type ListenerDiagnostics struct {
	Status
	Counters ListenerCounters `json:"counters"`
}
type UpstreamCounters struct {
 HTTP3ActiveConnections uint64 `json:"http3_active_connections,omitempty"`
 HTTP3PeakConnections uint64 `json:"http3_peak_connections,omitempty"`
 HTTP3HandshakeFailed uint64 `json:"http3_handshake_failed,omitempty"`
 HTTP3StreamsStarted uint64 `json:"http3_streams_started,omitempty"`
 HTTP3ActiveStreams uint64 `json:"http3_active_streams,omitempty"`
 HTTP3PeakStreams uint64 `json:"http3_peak_streams,omitempty"`
	HTTP3Connections uint64 `json:"http3_connections,omitempty"`
	HTTP3Reused uint64 `json:"http3_reused,omitempty"`
	HTTP3StreamRejected uint64 `json:"http3_stream_rejected,omitempty"`
	HTTP3Attempts uint64 `json:"http3_attempts,omitempty"`
	HTTP3Responses uint64 `json:"http3_responses,omitempty"`
	HTTP3Fallbacks uint64 `json:"http3_fallbacks,omitempty"`
	HTTP3Failed uint64 `json:"http3_failed,omitempty"`
	Attempts              uint64 `json:"attempts"`
	ConfigurationRejected uint64 `json:"configuration_rejected"`
	TransportFailed       uint64 `json:"transport_failed"`
	ResponsesOpened       uint64 `json:"responses_opened"`
}
type Diagnostics struct {
 HTTP3 HTTP3PreviewStatus `json:"http3"`
	StartedAt            time.Time             `json:"started_at"`
	SampledAt            time.Time             `json:"sampled_at"`
	LastReconcileAttempt *time.Time            `json:"last_reconcile_attempt,omitempty"`
	LastReconcileSuccess *time.Time            `json:"last_reconcile_success,omitempty"`
	ReconcileAttempts    uint64                `json:"reconcile_attempts"`
	ReconcileErrors      uint64                `json:"reconcile_errors"`
	ProtectedAddresses   []string              `json:"protected_addresses"`
	Listeners            []ListenerDiagnostics `json:"listeners"`
	Upstream             UpstreamCounters      `json:"upstream"`
	HTTPAdmission reliability.Snapshot `json:"http_admission"`
 NetworkResources     netbudget.Snapshot    `json:"network_resources"`
	NetworkSecurity      netguard.Snapshot     `json:"network_security"`
}
type upstreamCounters struct {
	h3Connections,h3Reused,h3StreamRejected atomic.Uint64
 h3ActiveConnections,h3PeakConnections,h3HandshakeFailed,h3StreamsStarted,h3ActiveStreams,h3PeakStreams atomic.Uint64
	h3Attempts,h3Responses,h3Fallbacks,h3Failed atomic.Uint64
	attempts, configRejected, transportFailed, responsesOpened atomic.Uint64
}

// Snapshot returns a bounded copy of observed state. Counters are sampled
// independently while requests run; no per-request event journal is kept.
func (m *Manager) Diagnostics() Diagnostics {
	m.mu.Lock()
	defer m.mu.Unlock()
 return m.diagnosticsLocked()
}

func (m *Manager) TryDiagnostics()(Diagnostics,bool){
 if !m.mu.TryLock(){return Diagnostics{},false};defer m.mu.Unlock();return m.diagnosticsLocked(),true
}
func (m *Manager) diagnosticsLocked() Diagnostics {
 d := Diagnostics{StartedAt: m.startedAt, SampledAt: time.Now().UTC(), ReconcileAttempts: m.reconcileAttempts, ReconcileErrors: m.reconcileErrors, Listeners: []ListenerDiagnostics{}, ProtectedAddresses: []string{}}
	if !m.lastAttempt.IsZero() {
		t := m.lastAttempt
		d.LastReconcileAttempt = &t
	}
	if !m.lastSuccess.IsZero() {
		t := m.lastSuccess
		d.LastReconcileSuccess = &t
	}
	for _, addr := range m.protected {
		d.ProtectedAddresses = append(d.ProtectedAddresses, addr.String())
	}
	for id, s := range m.status {
		d.Listeners = append(d.Listeners, ListenerDiagnostics{Status: m.observed(s), Counters: m.metrics[id].snapshot()})
	}
	sort.Slice(d.Listeners, func(i, j int) bool { return d.Listeners[i].ID < d.Listeners[j].ID })
	if m.requests !=nil{d.HTTPAdmission=m.requests.Snapshot()}
 if m.netBudget != nil {
		d.NetworkResources = m.netBudget.Snapshot()
	}
	if m.netGuard != nil {
		d.NetworkSecurity = m.netGuard.Snapshot(d.SampledAt)
	}
	d.HTTP3 = m.http3StatusLocked()
 d.Upstream = UpstreamCounters{HTTP3ActiveConnections:m.upstream.h3ActiveConnections.Load(),HTTP3PeakConnections:m.upstream.h3PeakConnections.Load(),HTTP3HandshakeFailed:m.upstream.h3HandshakeFailed.Load(),HTTP3StreamsStarted:m.upstream.h3StreamsStarted.Load(),HTTP3ActiveStreams:m.upstream.h3ActiveStreams.Load(),HTTP3PeakStreams:m.upstream.h3PeakStreams.Load(), HTTP3Connections:m.upstream.h3Connections.Load(),HTTP3Reused:m.upstream.h3Reused.Load(),HTTP3StreamRejected:m.upstream.h3StreamRejected.Load(),HTTP3Attempts:m.upstream.h3Attempts.Load(), HTTP3Responses:m.upstream.h3Responses.Load(), HTTP3Fallbacks:m.upstream.h3Fallbacks.Load(), HTTP3Failed:m.upstream.h3Failed.Load(), Attempts: m.upstream.attempts.Load(), ConfigurationRejected: m.upstream.configRejected.Load(), TransportFailed: m.upstream.transportFailed.Load(), ResponsesOpened: m.upstream.responsesOpened.Load()}
	return d
}
