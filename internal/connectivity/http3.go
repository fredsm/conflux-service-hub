package connectivity

import (
	"net/netip"
	"strings"
)

// These modes are prospective planning inputs, not persisted registry fields.
// The zero values deliberately preserve the existing transport.
type HTTPIngressMode string
type HTTPUpstreamMode string

const (
	HTTPIngressTCP           HTTPIngressMode  = "tcp"
	HTTPIngressDual          HTTPIngressMode  = "tcp-quic"
	HTTPIngressQUIC          HTTPIngressMode  = "quic-only"
	HTTPUpstreamConventional HTTPUpstreamMode = "conventional"
	HTTPUpstreamPreferH3     HTTPUpstreamMode = "prefer-h3"
	HTTPUpstreamRequireH3    HTTPUpstreamMode = "require-h3"
)

// HTTP3Deployment is an immutable, locally supplied planning boundary.
// Its zero value permits neither inbound nor outbound HTTP/3.
type HTTP3Deployment struct {
	inbound, outbound bool
	binds             []netip.AddrPort
}

// ParseHTTP3Deployment accepts only explicit deployment opt-ins and exact
// nonprivileged UDP addresses. It neither binds sockets nor changes the OS.
// The caller must obtain these values from trusted local configuration.
func ParseHTTP3Deployment(inbound, outbound, binds string) (HTTP3Deployment, error) {
	parse := func(value string) (bool, bool) {
		switch value {
		case "", "false":
			return false, true
		case "true":
			return true, true
		default:
			return false, false
		}
	}
	i, ok := parse(inbound)
	o, valid := parse(outbound)
	if !ok || !valid || (!i && binds != "") || (i && binds == "") || len(binds) > 4096 {
		return HTTP3Deployment{}, ErrInvalid
	}
	p := HTTP3Deployment{inbound: i, outbound: o}
	if binds == "" {
		return p, nil
	}
	for _, raw := range strings.Split(binds, ",") {
		a, err := netip.ParseAddrPort(raw)
		if err != nil || !validHTTP3Bind(a) || a.String() != raw || len(p.binds) >= MaxEnabledListeners {
			return HTTP3Deployment{}, ErrInvalid
		}
		for _, prev := range p.binds {
			if prev == a {
				return HTTP3Deployment{}, ErrConflict
			}
		}
		p.binds = append(p.binds, a)
	}
	return p, nil
}

func validHTTP3Bind(a netip.AddrPort) bool {
	ip := a.Addr()
	return a.IsValid() && a.Port() >= 1024 && ip.Zone() == "" && !ip.Is4In6() &&
		(ip.IsLoopback() || ip.IsGlobalUnicast()) && !ip.IsLinkLocalUnicast()
}

// HTTPIngressBinds validates a prospective mode and describes its socket
// namespaces. It is independent of runtime capability and deployment approval.
// An HTTPS record is still an HTTPS record: UDP is NOT a UDP Relay Flux.
func HTTPIngressBinds(l Listener, mode HTTPIngressMode) ([]NetworkBind, error) {
	if !IsHTTPListener(l.Protocol) || !validListener(l) {
		return nil, ErrInvalid
	}
	tcp := NetworkBind{Protocol: TCPProtocol, Address: l.Address}
	udp := NetworkBind{Protocol: UDPProtocol, Address: l.Address}
	switch mode {
	case "", HTTPIngressTCP:
		return []NetworkBind{tcp}, nil
	case HTTPIngressDual, HTTPIngressQUIC:
		a, _ := netip.ParseAddrPort(l.Address)
		if l.Protocol != "https" || !ValidID(l.CertificateProfileID) || !validHTTP3Bind(a) {
			return nil, ErrInvalid
		}
		if mode == HTTPIngressDual {
			return []NetworkBind{tcp, udp}, nil
		}
		return []NetworkBind{udp}, nil
	default:
		return nil, ErrInvalid
	}
}

// CheckHTTPIngressPlan checks the prospective bind set against other desired
// listeners and deployment reservations (excluding this listener's own TCP
// reservation). Protected endpoints are reserved in BOTH namespaces.
// The result is validation only, never permission to start a live listener.
func CheckHTTPIngressPlan(l Listener, mode HTTPIngressMode, deployment HTTP3Deployment, occupied []NetworkBind, protected []netip.AddrPort, independentIngress bool) error {
	binds, err := HTTPIngressBinds(l, mode)
	if err != nil {
		return err
	}
	for _, b := range binds {
		if b.Protocol == UDPProtocol {
			if !deployment.inbound || independentIngress {
				return ErrInvalid
			}
			a, _ := netip.ParseAddrPort(b.Address)
			approved := false
			for _, allow := range deployment.binds {
				if allow == a {
					approved = true
					break
				}
			}
			if !approved {
				return ErrInvalid
			}
		}
		for _, other := range occupied {
			if other.Protocol != TCPProtocol && other.Protocol != UDPProtocol {
				return ErrInvalid
			}
			a, parseErr := netip.ParseAddrPort(other.Address)
			if parseErr != nil || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().Is4In6() || a.String() != other.Address {
				return ErrInvalid
			}
			if BindConflict(Listener{Address: b.Address, Protocol: b.Protocol}, Listener{Address: other.Address, Protocol: other.Protocol}) {
				return ErrConflict
			}
		}
		for _, a := range protected {
			if !a.IsValid() || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().Is4In6() {
				return ErrInvalid
			}
			if BindConflict(Listener{Address: b.Address, Protocol: b.Protocol}, Listener{Address: a.String(), Protocol: b.Protocol}) {
				return ErrConflict
			}
		}
	}
	return nil
}

// CheckHTTPUpstreamPlan validates only transport selection. The eventual
// client must still use the existing registered-origin, egress and TLS policy.
func CheckHTTPUpstreamPlan(u Upstream, mode HTTPUpstreamMode, deployment HTTP3Deployment) error {
	if !validOrigin(u) {
		return ErrInvalid
	}
	switch mode {
	case "", HTTPUpstreamConventional:
		return nil
	case HTTPUpstreamPreferH3, HTTPUpstreamRequireH3:
		if !deployment.outbound || !strings.HasPrefix(u.Origin, "https://") {
			return ErrInvalid
		}
		return nil
	default:
		return ErrInvalid
	}
}
