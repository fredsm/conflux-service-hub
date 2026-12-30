package connectivity

import (
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
)

func TestHTTP3Deployment(t *testing.T) {
	for _, tc := range []struct{ in, out, binds string }{
		{"yes", "", ""}, {"", "TRUE", ""}, {"false", "", "127.0.0.1:9443"},
		{"true", "", ""}, {"true", "", "0.0.0.0:9443"}, {"true", "", "[::]:9443"},
		{"true", "", "127.0.0.1:443"}, {"true", "", "[::ffff:127.0.0.1]:9443"},
		{"true", "", "[fe80::1%eth0]:9443"}, {"true", "", "127.0.0.1:9443,127.0.0.1:9443"},
		{"true", "", "127.0.0.1:9443,"},
	} {
		if _, err := ParseHTTP3Deployment(tc.in, tc.out, tc.binds); err == nil {
			t.Errorf("accepted %+v", tc)
		}
	}
	if _, err := ParseHTTP3Deployment("true", "true", "127.0.0.1:9443,[::1]:9443"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHTTP3Deployment("", "true", ""); err != nil {
		t.Fatal(err)
	}
}

func TestHTTP3IngressPlanning(t *testing.T) {
	l := Listener{Enabled: true, Address: "127.0.0.1:9443", Protocol: "https", CertificateProfileID: "server"}
	p, err := ParseHTTP3Deployment("true", "", "127.0.0.1:9443")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		mode        HTTPIngressMode
		deployment  HTTP3Deployment
		occupied    []NetworkBind
		protected   []netip.AddrPort
		independent bool
		want        error
	}{
		{"legacy", "", HTTP3Deployment{}, nil, nil, false, nil},
		{"dual", HTTPIngressDual, p, nil, nil, false, nil},
		{"only", HTTPIngressQUIC, p, nil, nil, false, nil},
		{"disabled", HTTPIngressDual, HTTP3Deployment{}, nil, nil, false, ErrInvalid},
		{"independent", HTTPIngressDual, p, nil, nil, true, ErrInvalid},
		{"udp conflict", HTTPIngressDual, p, []NetworkBind{{UDPProtocol, l.Address}}, nil, false, ErrConflict},
		{"tcp conflict", HTTPIngressDual, p, []NetworkBind{{TCPProtocol, l.Address}}, nil, false, ErrConflict},
		{"wildcard conflict", HTTPIngressQUIC, p, []NetworkBind{{UDPProtocol, "[::]:9443"}}, nil, false, ErrConflict},
		{"separate socket", HTTPIngressQUIC, p, []NetworkBind{{TCPProtocol, l.Address}}, nil, false, nil},
		{"legacy TCP with UDP", HTTPIngressTCP, p, []NetworkBind{{UDPProtocol, l.Address}}, nil, false, nil},
		{"protected", HTTPIngressQUIC, p, nil, []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:9443")}, false, ErrConflict},
		{"unknown mode", "automatic", p, nil, nil, false, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := CheckHTTPIngressPlan(l, tc.mode, tc.deployment, tc.occupied, tc.protected, tc.independent)
			if !errors.Is(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	b, err := HTTPIngressBinds(l, HTTPIngressDual)
	if err != nil || len(b) != 2 || b[0].Protocol != TCPProtocol || b[1].Protocol != UDPProtocol {
		t.Fatalf("dual: %v %v", b, err)
	}
	l.Address = "127.0.0.1:9444"
	if CheckHTTPIngressPlan(l, HTTPIngressQUIC, p, nil, nil, false) == nil {
		t.Fatal("unapproved bind")
	}
	l.Address = "127.0.0.1:9443"
	l.CertificateProfileID = ""
	l.Enabled = false
	if _, err := HTTPIngressBinds(l, HTTPIngressDual); err == nil {
		t.Fatal("missing TLS profile")
	}
	l.Protocol = "http"
	if _, err := HTTPIngressBinds(l, HTTPIngressQUIC); err == nil {
		t.Fatal("plaintext QUIC")
	}
}

func TestHTTP3UpstreamPlanningAndLegacyEncoding(t *testing.T) {
	u := Upstream{Origin: "https://example.test"}
	p, err := ParseHTTP3Deployment("", "true", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []HTTPUpstreamMode{HTTPUpstreamPreferH3, HTTPUpstreamRequireH3} {
		if CheckHTTPUpstreamPlan(u, mode, p) != nil {
			t.Fatal("authorized HTTPS rejected")
		}
		if CheckHTTPUpstreamPlan(u, mode, HTTP3Deployment{}) == nil {
			t.Fatal("missing opt-in")
		}
		if CheckHTTPUpstreamPlan(Upstream{Origin: "http://example.test", AllowPlainHTTP: true}, mode, p) == nil {
			t.Fatal("plaintext HTTP/3")
		}
	}
	if CheckHTTPUpstreamPlan(u, "", HTTP3Deployment{}) != nil {
		t.Fatal("legacy rejected")
	}
	if CheckHTTPUpstreamPlan(u, "auto", p) == nil {
		t.Fatal("unknown mode")
	}
	d := Configuration{Upstream: &u}
	encoded, err := json.Marshal(d)
	if err != nil || string(encoded) != "{\"upstream\":{\"origin\":\"https://example.test\"}}" {
		t.Fatalf("legacy encoding: %s %v", encoded, err)
	}
}
