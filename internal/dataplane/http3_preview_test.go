package dataplane

import (
	"net"
	"testing"
)

func TestHTTP3PreviewParser(t *testing.T) {
	for _, raw := range []string{
		"edge=0.0.0.0:9443", "edge=192.0.2.1:9443", "edge=[::]:9443",
		"edge=[::ffff:127.0.0.1]:9443", "edge=127.0.0.1:443", "edge=127.0.0.1:0",
		"EDGE=127.0.0.1:9443", "edge=127.0.0.1:9443,", "edge =127.0.0.1:9443",
		"edge=127.0.0.1:9443,edge=127.0.0.1:9444", "edge=127.0.0.1:9443,other=127.0.0.1:9443",
		"a=127.0.0.1:9441,b=127.0.0.1:9442,c=127.0.0.1:9443,d=127.0.0.1:9444,e=127.0.0.1:9445",
	} {
		if _, err := ParseHTTP3Preview(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	if out, err := ParseHTTP3Preview(""); err != nil || out != nil {
		t.Fatalf("default %v %v", out, err)
	}
	if out, err := ParseHTTP3Preview("edge=127.0.0.1:9443,other=[::1]:9444"); err != nil || len(out) != 2 {
		t.Fatalf("valid %v %v", out, err)
	}
}

func checkUDPClosed(t *testing.T, address string) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", address)
	if err != nil {
		t.Fatalf("UDP bind %s was not released: %v", address, err)
	}
	_ = conn.Close()
}

func TestHTTP3PreviewQUICLimits(t *testing.T) {
	q := http3ServerConfig()
	if q.Allow0RTT || q.EnableDatagrams || q.MaxIncomingStreams <= 0 || q.MaxIncomingStreams > 8 ||
		q.MaxIncomingUniStreams <= 0 || q.MaxIncomingUniStreams > 4 ||
		q.MaxConnectionReceiveWindow > 512<<10 || q.HandshakeIdleTimeout <= 0 || q.MaxIdleTimeout <= 0 {
		t.Fatalf("unsafe preview limits: %+v", q)
	}
}
