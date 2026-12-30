package dataplane

import (
	"net/netip"
	"strings"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

const maxHTTP3PreviewListeners = 4

// ParseHTTP3Preview is a local deployment-only opt-in for the 14D-F
// integration checkpoint. It binds an existing listener ID to an exact
// loopback address. Public ingress and QUIC-only remain unavailable until
// hardening and persisted-mode compatibility have been verified.
func ParseHTTP3Preview(raw string) (map[string]string, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 1024 {
		return nil, connectivity.ErrInvalid
	}
	out := make(map[string]string)
	addresses := make(map[string]bool)
	for _, entry := range strings.Split(raw, ",") {
		id, address, ok := strings.Cut(entry, "=")
		a, err := netip.ParseAddrPort(address)
		if !ok || !connectivity.ValidID(id) || err != nil || a.String() != address ||
			!a.Addr().IsLoopback() || a.Addr().Is4In6() || a.Addr().Zone() != "" || a.Port() < 1024 ||
			len(out) >= maxHTTP3PreviewListeners {
			return nil, connectivity.ErrInvalid
		}
		if out[id] != "" || addresses[address] {
			return nil, connectivity.ErrConflict
		}
		out[id] = address
		addresses[address] = true
	}
	return out, nil
}

// EnableHTTP3Preview is startup-only. No request, registry record, blueprint
// or API can grant a UDP reservation. Relay approvals are supplied from the
// same trusted deployment configuration before the service plane starts.
func (m *Manager) EnableHTTP3Preview(raw string, udpRelayBinds []netip.AddrPort) error {
	preview, err := ParseHTTP3Preview(raw)
	if err != nil || len(preview) == 0 {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.closing.Load() || m.independent || len(m.http3Preview) != 0 || m.reconcileAttempts != 0 {
		return connectivity.ErrConflict
	}
	occupied := make([]connectivity.NetworkBind, 0, len(udpRelayBinds))
	for _, a := range udpRelayBinds {
		occupied = append(occupied, connectivity.NetworkBind{Protocol: connectivity.UDPProtocol, Address: a.String()})
	}
	for _, addr := range preview {
		d, err := connectivity.ParseHTTP3Deployment("true", "", addr)
		if err != nil {
			return err
		}
		// A placeholder verifies reservation shape, not TLS material. The
		// actual certificate and generation are fetched from the Vault.
		l := connectivity.Listener{Address: addr, Protocol: "https", CertificateProfileID: "preview"}
		if err := connectivity.CheckHTTPIngressPlan(l, connectivity.HTTPIngressDual, d, occupied, m.protected, false); err != nil {
			return err
		}
		if m.Reserved(l) {
			return connectivity.ErrConflict
		}
	}
	m.http3Preview = preview
	return nil
}

// Recheck every desired listener (including disabled records) before binding.
// The configured address is a fence: moving a preview listener must not
// silently degrade it to TCP or open a new UDP address.
func (m *Manager) http3PlanCode(p store.ListenerPlan, plans []store.ListenerPlan) string {
	addr := m.http3Preview[p.ID]
	if addr == "" || p.Listener.Address != addr || p.Listener.Protocol != "https" || p.TLS == nil || m.independent {
		return "http3_configuration_invalid"
	}
	d, err := connectivity.ParseHTTP3Deployment("true", "", addr)
	if err != nil {
		return "http3_configuration_invalid"
	}
	var occupied []connectivity.NetworkBind
	for _, other := range plans {
		if other.ID == p.ID {
			continue
		}
		protocol := connectivity.TCPProtocol
		if other.Listener.Protocol == connectivity.UDPProtocol {
			protocol = connectivity.UDPProtocol
		}
		occupied = append(occupied, connectivity.NetworkBind{Protocol: protocol, Address: other.Listener.Address})
	}
	if err := connectivity.CheckHTTPIngressPlan(p.Listener, connectivity.HTTPIngressDual, d, occupied, m.protected, m.independent); err != nil {
		return "http3_bind_conflict"
	}
	return "ready"
}
