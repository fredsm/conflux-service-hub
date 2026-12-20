package connectivity

import (
	"net/netip"
)

const (
	NetworkEndpointKind   = "network-endpoint"
	DestinationPolicyKind = "destination-policy"
	TCPProtocol           = "tcp"
	UDPProtocol           = "udp"
	ForwardProxyProtocol  = "forward-proxy"
)

// NetworkEndpoint is a fixed transport destination, not permission to dial.
// TLS uses the endpoint host as the verified identity.
type NetworkEndpoint struct {
	Protocol                   string `json:"protocol"`
	Host                       string `json:"host"`
	Port                       uint16 `json:"port"`
	TLS                        bool   `json:"tls,omitempty"`
	TrustProfileID             string `json:"trust_profile_id,omitempty"`
	ClientCertificateProfileID string `json:"client_certificate_profile_id,omitempty"`
}

func networkHost(host string) bool {
	if !ValidHost(host) {
		return false
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		return ip.String() == host
	}
	return true
}
func (e NetworkEndpoint) Valid() bool {
	if !networkHost(e.Host) || e.Port == 0 {
		return false
	}
	switch e.Protocol {
	case TCPProtocol:
		if e.TLS {
			return optionalID(e.TrustProfileID) && optionalID(e.ClientCertificateProfileID)
		}
	case UDPProtocol:
		if e.TLS {
			return false
		}
	default:
		return false
	}
	return e.TrustProfileID == "" && e.ClientCertificateProfileID == ""
}

// NetworkListener describes an exclusive prospective Flux attachment.
// Source CIDRs are a network admission restriction, not a client identity.
type NetworkListener struct {
	FluxID      string   `json:"flux_id"`
	SourceCIDRs []string `json:"source_cidrs"`
}

func IsNetworkProtocol(protocol string) bool {
	return protocol == TCPProtocol || protocol == UDPProtocol || protocol == ForwardProxyProtocol
}
func IsHTTPListener(protocol string) bool { return protocol == "http" || protocol == "https" }

func validNetworkListener(l Listener, addr netip.AddrPort) bool {
	// All network listeners require a trusted deployment binding; the store and listener manager independently
 // require an approved deployment binding.
	if addr.Port() < 1024 || (!addr.Addr().IsLoopback() && !addr.Addr().IsGlobalUnicast()) || addr.Addr().IsLinkLocalUnicast() ||
		l.Network == nil || !ValidID(l.Network.FluxID) || len(l.Network.SourceCIDRs) == 0 ||
		!ValidEgressDefinition(l.Network.SourceCIDRs, false) {
		return false
	}
	switch l.Protocol {
	case UDPProtocol:
		return l.CertificateProfileID == "" && l.ClientTrustProfileID == ""
	case TCPProtocol:
		return optionalID(l.CertificateProfileID) && optionalID(l.ClientTrustProfileID) && (l.ClientTrustProfileID == "" || l.CertificateProfileID != "")
	case ForwardProxyProtocol:
		return ValidID(l.CertificateProfileID) && optionalID(l.ClientTrustProfileID) && (!l.Enabled || ValidID(l.ClientTrustProfileID))
	default:
		return false
	}
}

// NetworkBind is an exact root/deployment-owned reservation, separate from
// desired configuration. A future runtime must receive a trusted allowlist;
// registry writes cannot supply one. This helper never opens a socket.
type NetworkBind struct {
	Protocol string
	Address  string
}

func NetworkBindApproved(l Listener, approved []NetworkBind, protected []netip.AddrPort) bool {
	if !IsNetworkProtocol(l.Protocol) || !validListener(l) {
		return false
	}
	for _, a := range protected {
		if !a.IsValid() || BindConflict(l, Listener{Address: a.String(), Protocol: l.Protocol}) {
			return false
		}
	}
	for _, a := range approved {
		if a.Protocol == l.Protocol && a.Address == l.Address {
			return true
		}
	}
	return false
}
