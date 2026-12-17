package httpflux

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
)

func TestMapping(t *testing.T) {
	for _, row := range []struct{ mode, base, prefix, path, want string }{
		{"preserve", "", "/maps", "/maps/a/", "/maps/a/"},
		{"strip-prefix", "", "/maps", "/maps", "/"},
		{"strip-prefix", "", "/maps", "/maps/", "/"},
		{"strip-prefix", "", "/", "/a", "/a"},
		{"replace-prefix", "/data", "/maps", "/maps", "/data"},
		{"replace-prefix", "/data", "/maps", "/maps/", "/data/"},
		{"replace-prefix", "/data", "/", "/", "/data"},
		{"replace-prefix", "/", "/maps", "/maps/a", "/a"},
		{"fixed", "/route", "/maps", "/maps/a", "/route"},
	} {
		after, err := mappedPath(flux.HTTPSettings{PathMode: row.mode, UpstreamPath: row.base}, row.prefix, row.path)
		if err != nil || after != row.want {
			t.Fatalf("%+v => %q %v", row, after, err)
		}
	}
	for _, path := range []string{"/mapsx", "/maps//", "/maps/../private", "/maps/%2F", "//maps"} {
		if _, err := mappedPath(flux.HTTPSettings{PathMode: "strip-prefix"}, "/maps", path); err == nil {
			t.Fatal("accepted", path)
		}
	}
	s := flux.HTTPSettings{QueryMode: "allowlist", QueryAllowlist: []string{"q"}}
	if q, err := mappedQuery(s, "q=a%20b&drop=x&q=b"); err != nil || q != "q=a%20b&q=b" {
		t.Fatal(q, err)
	}
	for _, q := range []string{"q=%xx", "q=%00", "q=x;y=z", "q=x&&q=y", "=x"} {
		if _, err := mappedQuery(s, q); err == nil {
			t.Fatal("accepted", q)
		}
	}
}

func TestProxyForwardingAndLimits(t *testing.T) {
	ctx := context.Background()
	def := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "proxy", Name: "Proxy", Type: flux.HTTPProxyType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"origin"}, Settings: json.RawMessage(`{"upstream_id":"origin","methods":["POST","GET"],"path_mode":"strip-prefix","max_request_bytes":8,"max_response_bytes":12,"query_mode":"allowlist","query_allowlist":["q"],"request_header_allowlist":["Content-Type","X-Test"]}`)}
	lib := runtime.NewLibrary()
	if err := lib.RegisterHTTPPreparation(func(context.Context, flux.Definition) (int64, error) { return 1, nil }); err != nil {
		t.Fatal(err)
	}
	calls := 0
	do := func(ctx context.Context, id string, rev uint64, origin string, r *http.Request) (*http.Response, error) {
		calls++
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if id != "proxy" || rev != 1 || origin != "origin" || r.URL.Scheme != "" || r.URL.Host != "" || r.Host != "" || r.URL.RequestURI() != "/tile?q=a%20b" || string(body) != "data" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Test") != "" || r.Header.Get("Content-Type") != "text/plain" {
			t.Fatalf("bad outbound: %+v %q %v", r.URL, body, r.Header)
		}
		return &http.Response{StatusCode: 201, ContentLength: 2, Header: http.Header{"Content-Type": {"text/plain"}, "Set-Cookie": {"secret=bad"}, "Connection": {"ETag"}, "ETag": {"gone"}}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	}
	if err := lib.RegisterHTTPProxy(func(d flux.Definition, p runtime.PreparedHTTP) (runtime.Instance, error) {
		return NewProxy(d.ID, p.Settings, do)
	}); err != nil {
		t.Fatal(err)
	}
	exec := runtime.NewEmbedded(lib)
	defer exec.Close(ctx)
	if err := exec.Apply(ctx, def, 1); err != nil {
		t.Fatal(err)
	}
	route := connectivity.Route{FluxID: "proxy", PathPrefix: "/edge", Action: "invoke"}
	send := func(method, body string, want int, admitted bool) {
		t.Helper()
		req := httptest.NewRequest(method, "/edge/tile?q=a%20b&secret=ignored", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer secret")
		req.Header.Set("Connection", "X-Test")
		req.Header.Set("X-Test", "secret")
		req.Header.Set("Content-Type", "text/plain")
		if admitted {
			req = req.WithContext(runtime.WithAdmittedRoute(req.Context(), route))
		}
		w := httptest.NewRecorder()
		if !exec.DispatchHTTP("proxy", 1, w, req) {
			t.Fatal("no dispatch")
		}
		if w.Code != want || w.Header().Get("Set-Cookie") != "" || w.Header().Get("ETag") != "" {
			t.Fatalf("%d %v %s", w.Code, w.Header(), w.Body.String())
		}
		if want == 201 && w.Body.String() != "ok" {
			t.Fatal(w.Body.String())
		}
	}
	send("POST", "data", 201, true)
	send("POST", "too large", 413, true)
	send("DELETE", "data", 405, true)
	send("POST", "data", 503, false)
	if calls != 1 {
		t.Fatalf("unexpected outbound count %d", calls)
	}
	// API relay remains unavailable.
	def.Type = flux.APIRelayType
	if _, err := lib.Prepare(def); err == nil {
		t.Fatal("relay activated early")
	}
}
