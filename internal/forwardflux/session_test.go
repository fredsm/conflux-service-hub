package forwardflux

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRequestTargets(t *testing.T) {
	for _, tc := range []struct {
		raw, host string
		port      uint16
		valid     bool
	}{
		{"GET http://example.test/a?x=1 HTTP/1.1", "example.test", 80, true},
		{"CONNECT example.test:443 HTTP/1.1", "example.test", 443, true},
		{"CONNECT [::1]:443 HTTP/1.1", "::1", 443, true},
		{"GET /admin HTTP/1.1", "", 0, false},
		{"GET https://example.test/ HTTP/1.1", "", 0, false},
		{"GET http://user@example.test/ HTTP/1.1", "", 0, false},
		{"CONNECT example.test HTTP/1.1", "", 0, false},
		{"CONNECT example.test:0443 HTTP/1.1", "", 0, false},
		{"CONNECT example.test:443/path HTTP/1.1", "", 0, false},
		{"GET http://[example.test]:80/ HTTP/1.1", "", 0, false},
	} {
		r, e := http.ReadRequest(bufio.NewReader(strings.NewReader(tc.raw + "\r\nHost: example.test\r\n\r\n")))
		if e != nil {
			if tc.valid {
				t.Fatal(tc.raw, e)
			}
			continue
		}
		target, e := requestTarget(r)
		if (e == nil) != tc.valid || tc.valid && (target.Host != tc.host || target.Port != tc.port) {
			t.Fatal(tc.raw, target, e)
		}
	}
}
func TestForwardHTTPAndBufferedCONNECT(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Remove") != "" {
			w.WriteHeader(500)
			return
		}
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s", r.URL.Path, b)
	}))
	defer upstream.Close()
	addr := strings.TrimPrefix(upstream.URL, "http://")
	settings := flux.NetworkSettings{IdleSeconds: 3, MaxDurationSeconds: 5, MaxBytesPerSession: 1024, AllowCONNECT: true}
	for _, tunnel := range []bool{false, true} {
		caller, proxy := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		caller.SetDeadline(time.Now().Add(5 * time.Second))
		ended := make(chan error, 1)
		a := runtime.ForwardAdmission{Dial: func(ctx context.Context, target runtime.ForwardTarget, method string) (net.Conn, error) {
			if net.JoinHostPort(target.Host, fmt.Sprint(target.Port)) != addr {
				return nil, fmt.Errorf("unexpected authority")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		},
			Check: func(context.Context, runtime.ForwardTarget, string, netip.AddrPort) error { return nil },
		}
		go func() { ended <- serve(ctx, proxy, settings, a) }()
		request := "POST " + upstream.URL + "/hello HTTP/1.1\r\nHost: " + addr + "\r\nProxy-Authorization: secret\r\nConnection: X-Remove\r\nX-Remove: secret\r\nContent-Length: 3\r\n\r\nabc"
		if tunnel {
			request = "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n\r\nGET /hello HTTP/1.1\r\nHost: " + addr + "\r\nConnection: close\r\n\r\n"
		}
		// net.Pipe writes may block until consumed; keep reader independent.
		write := make(chan error, 1)
		go func() { _, e := io.WriteString(caller, request); write <- e }()
		br := bufio.NewReader(caller)
		if tunnel {
			r, e := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
			if e != nil || r.StatusCode != 200 {
				t.Fatal(r, e)
			}
		}
		resp, e := http.ReadResponse(br, &http.Request{Method: "GET"})
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := "/hello abc"
		if tunnel {
			want = "/hello "
		}
		if e != nil || resp.StatusCode != 200 || string(b) != want {
			t.Fatal(resp.StatusCode, string(b), e)
		}
		caller.Close()
		cancel()
		<-write
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Fatal("session not reclaimed")
		}
	}
}

func TestProxyLimitsBeforeDial(t *testing.T) {
	settings := flux.NetworkSettings{IdleSeconds: 3, MaxDurationSeconds: 5, MaxBytesPerSession: 4}
	for _, tc := range []struct {
		request string
		status  int
	}{
		{"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n", 403},
		{"POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\n", 413},
	} {
		caller, proxy := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		caller.SetDeadline(time.Now().Add(5 * time.Second))
		var dialed atomic.Bool
		a := runtime.ForwardAdmission{Dial: func(context.Context, runtime.ForwardTarget, string) (net.Conn, error) {
			dialed.Store(true)
			return nil, errors.New("unexpected dial")
		}}
		done := make(chan error, 1)
		go func() { done <- serve(ctx, proxy, settings, a) }()
		if _, e := io.WriteString(caller, tc.request); e != nil {
			t.Fatal(e)
		}
		r, e := http.ReadResponse(bufio.NewReader(caller), nil)
		if e != nil || r.StatusCode != tc.status {
			t.Fatal(r, e)
		}
		r.Body.Close()
		caller.Close()
		cancel()
		<-done
		if dialed.Load() {
			t.Fatal("rejected request opened upstream")
		}
	}
}
func TestActiveCONNECTRevocation(t *testing.T) {
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, e := listener.Accept()
		if e == nil {
			accepted <- c
		}
	}()
	caller, proxy := net.Pipe()
	defer caller.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	caller.SetDeadline(time.Now().Add(7 * time.Second))
	var checks atomic.Int32
	a := runtime.ForwardAdmission{Dial: func(ctx context.Context, _ runtime.ForwardTarget, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", listener.Addr().String())
	},
		Check: func(context.Context, runtime.ForwardTarget, string, netip.AddrPort) error {
			if checks.Add(1) > 1 {
				return errors.New("revoked")
			}
			return nil
		}}
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, proxy, flux.NetworkSettings{IdleSeconds: 6, MaxDurationSeconds: 8, MaxBytesPerSession: 1024, AllowCONNECT: true}, a)
	}()
	if _, e = io.WriteString(caller, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"); e != nil {
		t.Fatal(e)
	}
	br := bufio.NewReader(caller)
	r, e := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if e != nil || r.StatusCode != 200 {
		t.Fatal(r, e)
	}
	select {
	case c := <-accepted:
		defer c.Close()
	case <-ctx.Done():
		t.Fatal("no upstream")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("revoked tunnel did not stop")
	}
	if checks.Load() < 2 {
		t.Fatal("missing live check")
	}
	if _, e = br.ReadByte(); e == nil {
		t.Fatal("revoked tunnel still open")
	}
}
