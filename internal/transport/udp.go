package transport

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"net"
	"net/netip"
	"time"
)

// UDPDialer has exactly one registered destination and no caller-selected address.
type UDPDialer struct {
	endpoint connectivity.NetworkEndpoint
	egress   *Egress
	resolver Resolver
}

func NewUDPDialer(endpoint connectivity.NetworkEndpoint, policy connectivity.DestinationPolicy, protected []netip.AddrPort, resolver Resolver) (*UDPDialer, error) {
	if endpoint.Protocol != connectivity.UDPProtocol || !endpoint.Valid() || !policy.AllowsEndpoint(endpoint) {
		return nil, ErrEgress
	}
	e, err := CompileEgress(policy.AllowedCIDRs, policy.AllowLoopback, protected)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(endpoint.Host); err == nil && !e.Allows(ip, endpoint.Port) {
		return nil, ErrEgress
	}
	return &UDPDialer{endpoint, e, resolver}, nil
}
func (d *UDPDialer) Dial(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := d.egress.Resolve(ctx, d.resolver, d.endpoint.Host, d.endpoint.Port)
	if err != nil {
		return nil, err
	}
	var dial net.Dialer
	for _, ip := range ips {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Connected UDP pins both the remote address and port at the kernel boundary.
		c, e := dial.DialContext(ctx, "udp", netip.AddrPortFrom(ip, d.endpoint.Port).String())
		if e == nil {
			return c, nil
		}
	}
	return nil, ErrEgress
}
