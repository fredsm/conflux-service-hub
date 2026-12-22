package transport

import (
	"net/netip"
	"testing"
)

// The global fence must hold even for explicit broad IPv6 allowlists.
func TestTransitionAddressFence(t *testing.T) {
	e := &Egress{prefixes: []netip.Prefix{netip.MustParsePrefix("::/0"), netip.MustParsePrefix("0.0.0.0/0")}, loopback: true}
	for _, raw := range []string{"::192.168.1.1", "::ffff:0:192.168.1.1", "2001:0:abcd::1", "2002:c0a8:101::1", "64:ff9b::c0a8:101", "fec0::1", "::ffff:169.254.169.254"} {
		if e.Allows(netip.MustParseAddr(raw), 443) {
			t.Errorf("allowed transition or reserved address %s", raw)
		}
	}
	for _, raw := range []string{"::1", "fd12::1", "2606:4700::1", "::ffff:192.168.1.1"} {
		if !e.Allows(netip.MustParseAddr(raw), 443) {
			t.Errorf("denied supported explicitly allowed address %s", raw)
		}
	}
	if e.Allows(netip.MustParseAddr("::1"), 8443) {
		t.Fatal("management loopback allowed")
	}
}
