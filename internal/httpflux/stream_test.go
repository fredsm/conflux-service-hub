package httpflux

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
)

// Use real HTTP/1 server, transport and connection deadlines rather than
// ResponseRecorder for streaming (including chunked framing and disconnect).
func streamingServer(t *testing.T, settings string, handler http.Handler, observers ...func(*runtime.EmbeddedExecutor)) (*httptest.Server, *http.Client) {
	t.Helper()
	origin := httptest.NewServer(handler)
	t.Cleanup(origin.Close)
	target, e := url.Parse(origin.URL)
	if e != nil {
		t.Fatal(e)
	}
	transport := &http.Transport{DisableCompression: true, DisableKeepAlives: true}
	t.Cleanup(transport.CloseIdleConnections)
	outbound := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	lib := runtime.NewLibrary()
	if e = lib.RegisterHTTPPreparation(func(context.Context, flux.Definition) (int64, error) { return 1, nil }); e != nil {
		t.Fatal(e)
	}
	if e = lib.RegisterHTTPProxy(func(d flux.Definition, p runtime.PreparedHTTP) (runtime.Instance, error) {
		return NewProxy(d.ID, p.Settings, func(ctx context.Context, id string, revision uint64, upstream string, r *http.Request) (*http.Response, error) {
			req := r.Clone(ctx)
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			return outbound.Do(req)
		})
	}); e != nil {
		t.Fatal(e)
	}
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "stream", Name: "Stream", Type: flux.HTTPProxyType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"origin"}, Settings: json.RawMessage(settings)}
	ex := runtime.NewEmbedded(lib)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if e := ex.Close(ctx); e != nil {
			t.Error(e)
		}
	})
	if e = ex.Apply(context.Background(), d, 1); e != nil {
		t.Fatal(e)
	}
	for _, observe := range observers {
		observe(ex)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(runtime.WithAdmittedRoute(r.Context(), connectivity.Route{FluxID: d.ID, PathPrefix: "/", Action: "invoke"}))
		if !ex.DispatchHTTP(d.ID, 1, w, r) {
			http.Error(w, "unavailable", 503)
		}
	}))
	// Prove per-Flux deadlines supersede the old listener's absolute write
	// timeout, even when an upstream waits longer than the listener timeout.
	server.Config.ReadTimeout = time.Second
	server.Config.WriteTimeout = time.Second
	server.Start()
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 8 * time.Second
	return server, client
}

func TestStreamingUploadLimits(t *testing.T) {
	srv, client := streamingServer(t, `{"upstream_id":"origin","methods":["POST"],"streaming":true,"max_request_bytes":2097152,"max_response_bytes":1024,"request_idle_seconds":2,"response_idle_seconds":2,"max_duration_seconds":6}`, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, e := io.Copy(io.Discard, r.Body)
		if e != nil {
			w.WriteHeader(400)
			return
		}
		fmt.Fprint(w, n)
	}))
	exact := strings.Repeat("a", 2<<20)
	for i, row := range []struct {
		body io.Reader
		want string
	}{
		{strings.NewReader(exact), "2097152"},
		{io.NopCloser(strings.NewReader(exact)), "2097152"},
		{strings.NewReader("next"), "4"},
	} {
		resp, e := client.Post(srv.URL, "application/octet-stream", row.body)
		if e != nil {
			t.Fatalf("upload case %d: %v", i, e)
		}
		b, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		if e != nil || resp.StatusCode != 200 || string(b) != row.want {
			t.Fatalf("upload case %d: %d %s %v", i, resp.StatusCode, b, e)
		}
	}
	assertOversizedRequest(t, srv.URL, 2<<20, false)
	assertOversizedRequest(t, srv.URL, 2<<20, true)
	// Rejected requests must release their slot and not poison later requests.
	resp, e := client.Post(srv.URL, "application/octet-stream", strings.NewReader("next"))
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(resp.Body)
	if e != nil || resp.StatusCode != 200 || string(b) != "4" {
		t.Fatalf("after rejection: %d %s %v", resp.StatusCode, b, e)
	}
}

// A TCP peer that keeps transmitting an unwanted upload after the server has
// rejected it may see ECONNRESET/EPIPE instead of observing the HTTP error.
// Use a cooperative wire client to check the actual 413 without racing a
// client-library background writer against socket shutdown. For known-length
// preflight, send only headers. For unknown length, send exactly enough bytes
// to prove overflow and stop before the terminating chunk; the gateway must
// reject immediately rather than waiting for the end of the request.
func assertOversizedRequest(t *testing.T, address string, limit int, chunked bool) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(address, "http://"), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if !chunked {
		_, err = fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n", limit+1)
	} else {
		_, err = fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n", limit+1)
		if err == nil {
			_, err = io.WriteString(conn, strings.Repeat("a", limit+1))
		}
	}
	if err != nil {
		t.Fatalf("oversized request (chunked=%v): %v", chunked, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "POST"})
	if err != nil {
		t.Fatalf("oversized response (chunked=%v): %v", chunked, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(body), "request_too_large") || !resp.Close {
		t.Fatalf("oversized response (chunked=%v): %d %q close=%v err=%v", chunked, resp.StatusCode, body, resp.Close, err)
	}
}

func TestStreamingFlushAndDeadline(t *testing.T) {
	release := make(chan struct{})
	var exec *runtime.EmbeddedExecutor
	srv, client := streamingServer(t, `{"upstream_id":"origin","streaming":true,"max_duration_seconds":7,"response_idle_seconds":3,"max_concurrent_requests":1}`, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		// The second event arrives after the old listener write deadline.
		time.Sleep(1200 * time.Millisecond)
		fmt.Fprint(w, "data: second\n\n")
		w.(http.Flusher).Flush()
	}), func(e *runtime.EmbeddedExecutor) { exec = e })
	resp, e := client.Get(srv.URL)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	b := make([]byte, len("data: first\n\n"))
	if _, e = io.ReadFull(resp.Body, b); e != nil || string(b) != "data: first\n\n" {
		t.Fatalf("first event: %q %v", b, e)
	}
	busy, e := client.Get(srv.URL)
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, busy.Body)
	busy.Body.Close()
	if busy.StatusCode != 429 {
		t.Fatal(busy.StatusCode)
	}
	m := exec.HTTPMetrics("stream").Counters
	for deadline := time.Now().Add(500 * time.Millisecond); m.Busy != 1 || m.Rejected != 1; {
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
		m = exec.HTTPMetrics("stream").Counters
	}
	if m.Active != 1 || m.Peak != 1 || m.Busy != 1 || m.Rejected != 1 {
		t.Fatalf("busy metrics: %+v", m)
	}
	close(release)
	rest, e := io.ReadAll(resp.Body)
	if e != nil || string(rest) != "data: second\n\n" {
		t.Fatalf("second event: %q %v", rest, e)
	}
}

func TestStreamingResponseLimitIdleAndCancel(t *testing.T) {
	canceled := make(chan struct{}, 2)
	var exec *runtime.EmbeddedExecutor
	srv, client := streamingServer(t, `{"upstream_id":"origin","streaming":true,"max_response_bytes":8,"response_idle_seconds":1,"max_duration_seconds":5}`, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/known":
			w.Header().Set("Content-Length", "9")
			io.WriteString(w, "123456789")
		case "/over":
			io.WriteString(w, "1234")
			w.(http.Flusher).Flush()
			io.WriteString(w, "56789")
			w.(http.Flusher).Flush()
		case "/idle", "/cancel":
			io.WriteString(w, "data")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			canceled <- struct{}{}
		default:
			io.WriteString(w, "ok")
		}
	}), func(e *runtime.EmbeddedExecutor) { exec = e })
	resp, e := client.Get(srv.URL + "/known")
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 502 {
		t.Fatal(resp.StatusCode)
	}
	for _, path := range []string{"/over", "/idle"} {
		resp, e = client.Get(srv.URL + path)
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || e == nil || len(b) > 8 {
			t.Fatalf("%s: %d %q %v", path, resp.StatusCode, b, e)
		}
	}
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("idle upstream not canceled")
	}
	resp, e = client.Get(srv.URL + "/cancel")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.ReadFull(resp.Body, make([]byte, 4)); e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("disconnected upstream not canceled")
	}
	resp, e = client.Get(srv.URL + "/ok")
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil || string(b) != "ok" {
		t.Fatal(string(b), e)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		m := exec.HTTPMetrics("stream").Counters
		if m.Requests == 5 && m.Active == 0 && m.Completed == 1 && m.Rejected == 1 && m.Aborted == 3 {
			if m.ResponseLimit != 2 || m.Timeouts < 1 || m.Response2xx != 4 {
				t.Fatalf("transfer metrics: %+v", m)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("transfer counters not settled: %+v", m)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStreamingRequestIdle(t *testing.T) {
	started := make(chan struct{})
	srv, _ := streamingServer(t, `{"upstream_id":"origin","methods":["POST"],"streaming":true,"request_idle_seconds":1,"max_duration_seconds":5}`, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(204)
	}))
	conn, e := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	fmt.Fprint(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n")
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("upload was buffered before upstream")
	}
	resp, e := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "POST"})
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 408 {
		t.Fatal(resp.StatusCode)
	}
}

func TestStreamingTotalDeadline(t *testing.T) {
	canceled := make(chan struct{})
	srv, client := streamingServer(t, `{"upstream_id":"origin","streaming":true,"response_idle_seconds":3,"max_duration_seconds":1}`, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(canceled)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			if _, e := io.WriteString(w, "data\n"); e != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-tick.C:
			}
		}
	}))
	resp, e := client.Get(srv.URL)
	if e != nil {
		t.Fatal(e)
	}
	n, e := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if e == nil || n == 0 || resp.StatusCode != 200 {
		t.Fatalf("total deadline: %d %d %v", resp.StatusCode, n, e)
	}
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("total deadline did not cancel upstream")
	}
}
func TestBufferedModeKeepsPreflightLimit(t *testing.T) {
	srv, _ := streamingServer(t, `{"upstream_id":"origin","methods":["POST"],"max_request_bytes":2097152}`, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("oversized buffered body reached upstream")
		w.WriteHeader(500)
	}))
	assertOversizedRequest(t, srv.URL, 1<<20, false)
	assertOversizedRequest(t, srv.URL, 1<<20, true)
}
