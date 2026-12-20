package transport

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

type routeResolver []netip.Addr

func (r routeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r, nil
}
func TestRouteFenceRejectsMixedAnswersBeforeDial(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).AddrPort().Port()
	if port == 8443 || port == 8444 {
		t.Skip("protected port")
	}
	for _, protocol := range []string{connectivity.TCPProtocol, connectivity.UDPProtocol} {
		ep := connectivity.NetworkEndpoint{Protocol: protocol, Host: "target.example.test", Port: port}
		p := connectivity.DestinationPolicy{AllowedHostSuffixes: []string{"example.test"}, AllowedCIDRs: []string{"127.0.0.0/8"}, AllowedPorts: []uint16{ep.Port}, AllowLoopback: true,
			DeniedCIDRs: []string{"127.0.0.2/32"}, Routes: []connectivity.DestinationRoute{{ID: "local", Protocol: protocol, Hosts: []string{ep.Host}, Ports: []uint16{ep.Port}, CIDRs: []string{"127.0.0.0/24"}}}}
		for _, bad := range []string{"127.0.0.2", "127.0.1.1"} {
			resolver := routeResolver{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr(bad)}
			if protocol == connectivity.TCPProtocol {
				d, e := NewTCPDialer(ep, p, nil, nil, resolver, time.Second)
				if e != nil {
					t.Fatal(e)
				}
				if c, e := d.Dial(context.Background()); e != ErrEgress {
					if c != nil {
						c.Close()
					}
					t.Fatal("mixed TCP answer", bad, e)
				}
			}
			if protocol == connectivity.UDPProtocol {
				d, e := NewUDPDialer(ep, p, nil, resolver)
				if e != nil {
					t.Fatal(e)
				}
				if c, e := d.Dial(context.Background()); e != ErrEgress {
					if c != nil {
						c.Close()
					}
					t.Fatal("mixed UDP answer", bad, e)
				}
			}
		}
	}
}
