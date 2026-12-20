package transport

import (
	"context"
	"crypto/x509"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

type tcpResolver struct{ ips []netip.Addr }

func (r tcpResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r.ips, nil
}
func TestTCPDialerFixedDestination(t *testing.T) {
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	addr := listener.Addr().(*net.TCPAddr).AddrPort()
	if addr.Port() == 8443 || addr.Port() == 8444 {
		t.Skip("protected ephemeral port")
	}
	ep := connectivity.NetworkEndpoint{Protocol: "tcp", Host: "target.test", Port: addr.Port()}
	p := connectivity.DestinationPolicy{AllowedHosts: []string{ep.Host}, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowedPorts: []uint16{ep.Port}, AllowLoopback: true}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	d, e := NewTCPDialer(ep, p, nil, nil, tcpResolver{[]netip.Addr{addr.Addr(), netip.MustParseAddr("192.0.2.1")}}, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	if c, e := d.Dial(ctx); e == nil {
		c.Close()
		t.Fatal("mixed DNS answers permitted")
	}
	d, e = NewTCPDialer(ep, p, []netip.AddrPort{addr}, nil, tcpResolver{[]netip.Addr{addr.Addr()}}, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	if c, e := d.Dial(ctx); e == nil {
		c.Close()
		t.Fatal("protected destination dialed")
	}
	d, e = NewTCPDialer(ep, p, nil, nil, tcpResolver{[]netip.Addr{addr.Addr()}}, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	c, e := d.Dial(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	server, e := listener.Accept()
	if e != nil {
		t.Fatal(e)
	}
	server.Close()
}

func TestTCPDialerVerifiedTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()
	addr := srv.Listener.Addr().(*net.TCPAddr).AddrPort()
	if addr.Port() == 8443 || addr.Port() == 8444 {
		t.Skip("protected ephemeral port")
	}
	ep := connectivity.NetworkEndpoint{Protocol: "tcp", Host: addr.Addr().String(), Port: addr.Port(), TLS: true}
	p := connectivity.DestinationPolicy{AllowedHosts: []string{ep.Host}, AllowedCIDRs: []string{ep.Host + "/32"}, AllowedPorts: []uint16{ep.Port}, AllowLoopback: true}
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	cfg, e := OutboundTLS(ep.Host, roots, nil)
	if e != nil {
		t.Fatal(e)
	}
	d, e := NewTCPDialer(ep, p, nil, cfg, nil, 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	conn, e := d.Dial(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	conn.Close()
	cfg, e = OutboundTLS(ep.Host, x509.NewCertPool(), nil)
	if e != nil {
		t.Fatal(e)
	}
	d, e = NewTCPDialer(ep, p, nil, cfg, nil, 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	if conn, e = d.Dial(context.Background()); e == nil {
		conn.Close()
		t.Fatal("untrusted certificate accepted")
	}
}
