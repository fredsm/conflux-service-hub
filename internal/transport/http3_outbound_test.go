package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestHTTP3OutboundScopedTransport(t *testing.T) {
	var tcpHits, h3Hits atomic.Int64
	tcp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tcpHits.Add(1)
		_, _ = io.WriteString(w, "tcp")
	}))
	defer tcp.Close()
	host := strings.TrimPrefix(tcp.URL, "https://")
	udp, err := net.ListenPacket("udp4", host)
	if err != nil {
		t.Fatal(err)
	}
	h3 := &http3.Server{TLSConfig: &tls.Config{Certificates: tcp.TLS.Certificates}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h3Hits.Add(1)
		_, _ = io.WriteString(w, strings.Repeat("native-h3", 8192))
	})}
	defer udp.Close()
	defer h3.Close()
	go func() { _ = h3.Serve(udp) }()
	roots := x509.NewCertPool()
	roots.AddCert(tcp.Certificate())
	u := connectivity.Upstream{Origin: tcp.URL, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowLoopback: true}
	var active atomic.Int64
	var fallbacks atomic.Int64
	makeClient := func(mode connectivity.HTTPUpstreamMode, trust *x509.CertPool, protected []netip.AddrPort) *http.Client {
		t.Helper()
		cfg, err := OutboundTLS("127.0.0.1", trust, nil)
		if err != nil {
			t.Fatal(err)
		}
		cl, err := UpstreamClient(u, cfg, protected, nil)
		if err != nil {
			t.Fatal(err)
		}
		if mode != "" {
			ctx := WithHTTP3Upstream(context.Background(), HTTP3UpstreamSelection{ID: "origin", Mode: mode,
				Admit: func() (func(), func(), bool) {
					active.Add(1)
					var once sync.Once
					return func() { once.Do(func() { active.Add(-1) }) }, func() {}, true
				},
				Observe: func(s string) {
					if s == "fallback" {
						fallbacks.Add(1)
					}
				},
			})
			if err = ApplyHTTP3Upstream(ctx, "origin", u, cl); err != nil {
				t.Fatal(err)
			}
		}
		if err = ConfigureUpstreamTimeouts(cl, 2*time.Second, 5*time.Second); err != nil {
			t.Fatal(err)
		}
		return cl
	}
	fetch := func(cl *http.Client, proto int, want string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", tcp.URL+"/object", nil)
		r, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r.Body)
		closeErr := r.Body.Close()
		if err != nil || closeErr != nil || r.ProtoMajor != proto || string(b) != want {
			t.Fatalf("response %d length %d read %v close %v", r.ProtoMajor, len(b), err, closeErr)
		}
		if active.Load() != 0 {
			t.Fatal("session reservation leaked")
		}
	}
	fetch(makeClient("", roots, nil), 1, "tcp")
	fetch(makeClient(connectivity.HTTPUpstreamRequireH3, roots, nil), 3, strings.Repeat("native-h3", 8192))
	// Wrong trust and protected destination must never cause downgrade.
	for _, cl := range []*http.Client{
		makeClient(connectivity.HTTPUpstreamPreferH3, x509.NewCertPool(), nil),
		makeClient(connectivity.HTTPUpstreamPreferH3, roots, []netip.AddrPort{netip.MustParseAddrPort(host)}),
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		req, _ := http.NewRequestWithContext(ctx, "GET", tcp.URL, nil)
		r, err := cl.Do(req)
		cancel()
		if err == nil {
			r.Body.Close()
			t.Fatal("unsafe destination accepted")
		}
		if active.Load() != 0 || fallbacks.Load() != 0 {
			t.Fatal("unsafe failure downgraded or leaked")
		}
	}
	if tcpHits.Load() != 1 || h3Hits.Load() != 1 {
		t.Fatal("wrong transport selected")
	}
	// Replace the HTTP/3 server with a UDP blackhole, leaving TCP unchanged.
	_ = h3.Close()
	_ = udp.Close()
	blackhole, err := net.ListenPacket("udp4", host)
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	fetch(makeClient(connectivity.HTTPUpstreamPreferH3, roots, nil), 1, "tcp")
	if fallbacks.Load() != 1 {
		t.Fatal("missing safe fallback")
	}
	for _, tc := range []struct {
		mode   connectivity.HTTPUpstreamMode
		method string
	}{
		{connectivity.HTTPUpstreamRequireH3, "GET"},
		{connectivity.HTTPUpstreamPreferH3, "POST"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req, _ := http.NewRequestWithContext(ctx, tc.method, tcp.URL, nil)
		r, err := makeClient(tc.mode, roots, nil).Do(req)
		cancel()
		if err == nil {
			r.Body.Close()
			t.Fatal("unexpected downgrade")
		}
		if active.Load() != 0 {
			t.Fatal("session reservation leaked")
		}
	}
	if tcpHits.Load() != 2 || fallbacks.Load() != 1 {
		t.Fatal("strict/non-read request fell back")
	}
}

func TestHTTP3OutboundSelectionRejectsPlainHTTP(t *testing.T) {
	u := connectivity.Upstream{Origin: "http://127.0.0.1:18080", AllowPlainHTTP: true, AllowLoopback: true, AllowedCIDRs: []string{"127.0.0.1/32"}}
	cl, err := UpstreamClient(u, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithHTTP3Upstream(context.Background(), HTTP3UpstreamSelection{ID: "origin", Mode: connectivity.HTTPUpstreamRequireH3, Admit: func() (func(), func(), bool) { t.Fatal("unexpected admission"); return nil, nil, false }})
	if ApplyHTTP3Upstream(ctx, "origin", u, cl) == nil {
		t.Fatal("plain HTTP silently accepted")
	}
}

func TestHTTP3OutboundFallbackClassification(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://origin.example", nil)
	timeout := &quic.HandshakeTimeoutError{}
	if !h3FallbackEligible(req, timeout, false) || !h3FallbackEligible(req, &quic.IdleTimeoutError{}, false) {
		t.Fatal("silent pre-request timeout not eligible")
	}
	if h3FallbackEligible(req, timeout, true) || h3FallbackEligible(req, &quic.IdleTimeoutError{}, true) || h3FallbackEligible(req, errors.New("TLS failed"), false) || h3FallbackEligible(req, ErrEgress, false) {
		t.Fatal("unsafe fallback")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if h3FallbackEligible(req.WithContext(ctx), timeout, false) {
		t.Fatal("canceled fallback")
	}
}
