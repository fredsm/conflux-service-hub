package connectivity

import (
	"encoding/json"
	"net/netip"
	"testing"
)

func TestDestinationRoutingAndDenyPrecedence(t *testing.T) {
	p := DestinationPolicy{
		AllowedHosts:        []string{"public.example.test"},
		AllowedHostSuffixes: []string{"example.test"},
		AllowedCIDRs:        []string{"192.0.2.0/24"},
		AllowedPortRanges:   []PortRange{{First: 8000, Last: 8099}},
		DeniedHosts:         []string{"private.example.test"},
		DeniedHostSuffixes:  []string{"admin.example.test"},
		DeniedCIDRs:         []string{"192.0.2.3/32"},
		DeniedPorts:         []uint16{8001},
		Routes: []DestinationRoute{
			{ID: "api", Protocol: TCPProtocol, Hosts: []string{"api.example.test"}, Ports: []uint16{8000}, CIDRs: []string{"192.0.2.0/28"}},
			{ID: "events", Protocol: UDPProtocol, Hosts: []string{"events.example.test"}, Ports: []uint16{8002}, CIDRs: []string{"192.0.2.16/28"}},
		},
	}
	if !p.Valid() {
		t.Fatal("valid policy")
	}
	e := NetworkEndpoint{Protocol: TCPProtocol, Host: "api.example.test", Port: 8000}
	f, err := p.Fence(e)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ip      string
		allowed bool
	}{{"192.0.2.2", true}, {"192.0.2.3", false}, {"192.0.2.18", false}, {"198.51.100.1", false}} {
		if f.Allows(netip.MustParseAddr(tc.ip)) != tc.allowed {
			t.Fatal(tc)
		}
	}
	for _, bad := range []NetworkEndpoint{
		{Protocol: UDPProtocol, Host: e.Host, Port: e.Port},
		{Protocol: TCPProtocol, Host: e.Host, Port: 8002},
		{Protocol: TCPProtocol, Host: "private.example.test", Port: 8000},
		{Protocol: TCPProtocol, Host: "evil-example.test", Port: 8000},
	} {
		if p.AllowsEndpoint(bad) {
			t.Fatal("cross-route allowed", bad)
		}
	}
	p.Routes = nil
	for _, host := range []string{"private.example.test", "x.admin.example.test", "example.test", "badexample.test"} {
		e.Host = host
		if p.AllowsEndpoint(e) {
			t.Fatal("host denied or outside suffix", host)
		}
	}
	e.Host = "api.example.test"
	e.Port = 8001
	if p.AllowsEndpoint(e) {
		t.Fatal("denied port")
	}
	p.DeniedPorts = nil
	e.Port = 8000
	p.AllowedHostSuffixes = []string{"test"}
	if p.Valid() {
		t.Fatal("top-level suffix")
	}
	p.AllowedHostSuffixes = []string{"example.test"}
	p.AllowedPortRanges = []PortRange{{First: 9000, Last: 8000}}
	if p.Valid() {
		t.Fatal("reversed port range")
	}
}

func TestDestinationPolicyRejectsAmbiguousJSON(t *testing.T) {
	for _, raw := range []string{
		`{"allowed_hosts":["api.example.test"],"denied_hosts":["api.example.test"],"Denied_Hosts":[]}`,
		`{"routes":[{"id":"r","protocol":"tcp","cidrs":["192.0.2.0/24"],"cidrs":["198.51.100.0/24"]}]}`,
		`{"routes":[{"id":"r","unknown":true}]}`,
	} {
		var p DestinationPolicy
		if json.Unmarshal([]byte(raw), &p) == nil {
			t.Fatal("ambiguous policy", raw)
		}
	}
}
