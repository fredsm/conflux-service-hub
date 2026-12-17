package transport

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

type slowResolver struct{}

func (slowResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestConfiguredUpstreamTimeouts(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer s.Close()
	u := connectivity.Upstream{Origin: s.URL, AllowPlainHTTP: true, AllowLoopback: true, AllowedCIDRs: []string{"127.0.0.1/32"}}
	client, e := UpstreamClient(u, nil, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer client.CloseIdleConnections()
	if e = ConfigureUpstreamTimeouts(client, time.Second, time.Second); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "GET", s.URL, nil)
	if e != nil {
		t.Fatal(e)
	}
	started := time.Now()
	resp, e := client.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	var ne net.Error
	if !errors.As(e, &ne) || !ne.Timeout() || time.Since(started) > 4*time.Second {
		t.Fatalf("header deadline: %v", e)
	}

	// A name lookup must be bounded by the configured connect budget and
	// return a timeout, not a generic egress-policy failure.
	u.Origin = "http://origin.internal:8080"
	dnsClient, e := UpstreamClient(u, nil, nil, slowResolver{})
	if e != nil {
		t.Fatal(e)
	}
	defer dnsClient.CloseIdleConnections()
	if e = ConfigureUpstreamTimeouts(dnsClient, time.Second, 10*time.Second); e != nil {
		t.Fatal(e)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	req, e = http.NewRequestWithContext(ctx2, "GET", u.Origin, nil)
	if e != nil {
		t.Fatal(e)
	}
	started = time.Now()
	resp, e = dnsClient.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if !errors.As(e, &ne) || !ne.Timeout() || time.Since(started) > 4*time.Second {
		t.Fatalf("DNS connect deadline: %v", e)
	}
}
