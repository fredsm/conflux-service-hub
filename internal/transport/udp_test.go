package transport

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"net/netip"
	"testing"
)

func TestUDPTransportDestinationFence(t *testing.T) {
	ep := connectivity.NetworkEndpoint{Protocol: connectivity.UDPProtocol, Host: "127.0.0.1", Port: 19001}
	p := connectivity.DestinationPolicy{AllowedHosts: []string{ep.Host}, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowedPorts: []uint16{ep.Port}, AllowLoopback: true}
	if _, e := NewUDPDialer(ep, p, []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:19001")}, nil); e == nil {
		t.Fatal("protected destination allowed")
	}
	d, e := NewUDPDialer(ep, p, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if c, e := d.Dial(ctx); e == nil {
		c.Close()
		t.Fatal("cancelled dial")
	}
	ep.TLS = true
	if _, e = NewUDPDialer(ep, p, nil, nil); e == nil {
		t.Fatal("UDP TLS allowed")
	}
}
