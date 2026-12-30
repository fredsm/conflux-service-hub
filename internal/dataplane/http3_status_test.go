package dataplane

import (
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"testing"
)

func TestHTTP3PreviewStatusReadOnly(t *testing.T) {
	m := &Manager{}
	s := m.http3StatusLocked()
	if len(s.Inbound) != 0 || len(s.Outbound) != 0 || s.TLSVersion != "1.3" || s.ALPN != "h3" {
		t.Fatalf("disabled status %+v", s)
	}
	m.http3Preview = map[string]string{"edge": "127.0.0.1:19443"}
	m.http3Upstreams = map[string]connectivity.HTTPUpstreamMode{"origin": connectivity.HTTPUpstreamRequireH3}
	s = m.http3StatusLocked()
	if s.Inbound["edge"] != "127.0.0.1:19443" || s.Outbound["origin"] != connectivity.HTTPUpstreamRequireH3 || s.StreamsPerConnection != http3ServerConfig().MaxIncomingStreams {
		t.Fatalf("status %+v", s)
	}
	delete(s.Inbound, "edge")
	delete(s.Outbound, "origin")
	if len(m.http3Preview) != 1 || len(m.http3Upstreams) != 1 {
		t.Fatal("snapshot aliases configuration")
	}
}
