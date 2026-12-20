package transport

import (
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"net/netip"
	"time"
)

// NewForwardDialer turns a single policy-approved request authority into
// the same numeric-address-only dialer used by TCP Proxy. It never uses an
// environment proxy, and HTTPS inside CONNECT remains opaque.
func NewForwardDialer(host string, port uint16, p connectivity.DestinationPolicy, protected []netip.AddrPort, resolver Resolver, timeout time.Duration) (*TCPDialer, error) {
	return NewTCPDialer(connectivity.NetworkEndpoint{Protocol: connectivity.TCPProtocol, Host: host, Port: port}, p, protected, nil, resolver, timeout)
}
func (d *TCPDialer) AllowsPeer(peer netip.AddrPort) bool {
	return d != nil && peer.IsValid() && peer.Port() == d.endpoint.Port && d.egress.Allows(peer.Addr(), peer.Port())&&d.fence.Allows(peer.Addr())
}
