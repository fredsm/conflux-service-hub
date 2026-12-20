package connectivity

import (
	"errors"
	"net/netip"
	"testing"
)

func TestNetworkMetadataAndSocketNamespaces(t *testing.T) {
	tcp := listener("tcp", "127.0.0.1:19000", TCPProtocol)
	tcp.Listener.Network = &NetworkListener{FluxID: "tcp-flux", SourceCIDRs: []string{"127.0.0.1/32"}}
	udp := listener("udp", "127.0.0.1:19000", UDPProtocol)
	udp.Listener.Network = &NetworkListener{FluxID: "udp-flux", SourceCIDRs: []string{"127.0.0.1/32"}}
	if err := ValidateGraph([]Definition{tcp, udp}); err != nil {
		t.Fatal(err)
	}
	if BindConflict(*tcp.Listener, *udp.Listener) {
		t.Fatal("distinct namespaces conflict")
	}
	if !BindConflict(*tcp.Listener, Listener{Address: "127.0.0.1:19000", Protocol: "https"}) {
		t.Fatal("TCP/HTTPS conflict missed")
	}
	if err := ValidateGraph([]Definition{tcp, route("r", "tcp", "*", "/", "tcp-flux")}); !errors.Is(err, ErrReference) {
		t.Fatal(err)
	}
	dup := udp
	copyL := *udp.Listener
	dup.Listener = &copyL
	dup.Listener.Network = tcp.Listener.Network
	if err := ValidateGraph([]Definition{tcp, dup}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if !NetworkBindApproved(*tcp.Listener, []NetworkBind{{Protocol: TCPProtocol, Address: tcp.Listener.Address}}, nil) {
		t.Fatal("approved bind rejected")
	}
	if NetworkBindApproved(*tcp.Listener, []NetworkBind{{Protocol: UDPProtocol, Address: tcp.Listener.Address}}, nil) {
		t.Fatal("wrong protocol approved")
	}
	if NetworkBindApproved(*tcp.Listener, []NetworkBind{{Protocol: TCPProtocol, Address: tcp.Listener.Address}}, []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:19000")}) {
		t.Fatal("protected bind approved")
	}
	udp.Listener.Enabled = true
 if udp.Validate()!=nil{t.Fatal("UDP enabled metadata rejected")}
 tcp.Listener.Enabled = true
 if tcp.Validate()!=nil{t.Fatal("TCP enabled metadata rejected")}
	tcp.Listener.Enabled = false
	tcp.Listener.Address = "0.0.0.0:19000"
	if tcp.Validate() == nil {
		t.Fatal("wildcard network listener accepted")
	}
}

func TestNetworkDestinationMetadata(t *testing.T) {
	ep := NetworkEndpoint{Protocol: TCPProtocol, Host: "192.0.2.1", Port: 9000}
	p := DestinationPolicy{AllowedHosts: []string{ep.Host}, AllowedCIDRs: []string{"192.0.2.0/24"}, AllowedPorts: []uint16{9000}}
	if !p.AllowsEndpoint(ep) {
		t.Fatal("valid endpoint denied")
	}
	ep.Port = 9001
	if p.AllowsEndpoint(ep) {
		t.Fatal("unexpected port permitted")
	}
	ep.Port = 9000
	p.AllowedCIDRs = []string{"198.51.100.0/24"}
	if p.AllowsEndpoint(ep) {
		t.Fatal("unexpected CIDR permitted")
	}
	p.AllowedCIDRs = []string{"0.0.0.0/0"}
	if p.Valid() {
		t.Fatal("unrestricted CIDR")
	}
	p.AllowedCIDRs = []string{"192.0.2.0/24"}
	p.AllowedHosts = []string{"*.example.test"}
	if p.Valid() {
		t.Fatal("wildcard accepted")
	}
	ep.Protocol = UDPProtocol
	ep.TLS = true
	if ep.Valid() {
		t.Fatal("UDP TLS accepted")
	}
	ep.Protocol = TCPProtocol
	ep.TLS = false
	ep.TrustProfileID = "ca"
	if ep.Valid() {
		t.Fatal("plaintext trust profile accepted")
	}
}

func TestForwardListenerRequiresMutualTLS(t *testing.T){
 l:=listener("forward","127.0.0.1:19001",ForwardProxyProtocol)
 l.Listener.CertificateProfileID="server"
 l.Listener.Network=&NetworkListener{FluxID:"forward-flux",SourceCIDRs:[]string{"127.0.0.1/32"}}
 l.Listener.Enabled=true
 if l.Validate()==nil{t.Fatal("enabled Forward Proxy without client trust")}
 l.Listener.ClientTrustProfileID="clients"
 if l.Validate()!=nil{t.Fatal("valid mTLS listener rejected")}
}
