package remoteagent

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestOriginAndClosedProtocol(t *testing.T) {
	for _, raw := range []string{"http://host", "https://user@host", "https://host/other", "https://host?x", "https://host#x", "https://host/%2f"} {
		if _, e := Origin(raw); e == nil {
			t.Fatal("unsafe origin", raw)
		}
	}
	h := Heartbeat{Protocol: Protocol, NodeID: "remote-a", CoreIdentity: "1234567890abcdef1234567890abcdef", Version: "v1", OS: "linux", Arch: "arm64", Features: []string{"heartbeat-v1"}}
	if h.Validate() != nil {
		t.Fatal("valid report rejected")
	}
	h.Features = append(h.Features, "shell")
	if h.Validate() == nil {
		t.Fatal("unimplemented feature admitted")
	}
	var out Heartbeat
	if Decode([]byte(`{"command":"test"}`), &out) == nil {
		t.Fatal("unknown field admitted")
	}
	called := false
	s := httptest.NewServer(Handler(nil, func(context.Context, *tls.ConnectionState, Heartbeat, time.Time) (Ack, error) {
		called = true
		return Ack{}, nil
	}))
	defer s.Close()
	r, e := http.Post(s.URL+HeartbeatPath, "application/json", nil)
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != 403 || called {
		t.Fatal("non-TLS accepted", r.StatusCode)
	}
}
func TestBoundedListener(t *testing.T) {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	limited := LimitListener(l, 1)
	defer limited.Close()
	client, e := net.Dial("tcp", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	conn, e := limited.Accept()
	if e != nil {
		t.Fatal(e)
	}
	if e = conn.Close(); e != nil {
		t.Fatal(e)
	}
	next, e := net.Dial("tcp", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	c, e := limited.Accept()
	if e != nil {
		t.Fatal(e)
	}
	c.Close()
}
