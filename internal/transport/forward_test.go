package transport

import (
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"net/netip"
	"testing"
	"time"
)

func TestForwardDestinationPolicy(t *testing.T) {
	p := connectivity.DestinationPolicy{AllowedHosts: []string{"127.0.0.1"}, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowedPorts: []uint16{19001}, AllowLoopback: true}
	if _, e := NewForwardDialer("127.0.0.1", 19002, p, nil, nil, time.Second); e == nil {
		t.Fatal("unapproved port permitted")
	}
	if _, e := NewForwardDialer("127.0.0.1", 19001, p, []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:19001")}, nil, time.Second); e == nil {
		t.Fatal("protected bind permitted")
	}
	d, e := NewForwardDialer("127.0.0.1", 19001, p, nil, nil, time.Second)
	if e != nil || !d.AllowsPeer(netip.MustParseAddrPort("127.0.0.1:19001")) || d.AllowsPeer(netip.MustParseAddrPort("127.0.0.2:19001")) {
		t.Fatal("peer policy", e)
	}
}
