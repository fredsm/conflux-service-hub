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
	view := exec.HTTPMetrics("proxy")
	if !view.Available || view.ObservedRevision != 1 || view.Counters == nil {
		t.Fatal(view)
	}
	m := view.Counters
	if m.Requests != 3 || m.Completed != 1 || m.Rejected != 2 || m.Aborted != 0 || m.RequestLimit != 1 || m.RequestBytes != 4 || m.ResponseBytes != 2 || m.Response2xx != 1 || m.Active != 0 || m.Peak != 1 {
		t.Fatalf("unexpected metrics: %+v", m)
	}
	if err := exec.Apply(ctx, def, 2); err != nil {
		t.Fatal(err)
	}
	reset := exec.HTTPMetrics("proxy")
	if !reset.Available || reset.ObservedRevision != 2 || reset.Counters.Requests != 0 || reset.Counters.RequestBytes != 0 {
		t.Fatalf("revision counters not reset: %+v", reset)
	}
	// A library without an explicit relay factory must still fail closed.
	def.Type = flux.APIRelayType
	if _, err := lib.Prepare(def); err == nil {
		t.Fatal("relay activated without factory")
	}
}

func TestRelayAndSecurity(t *testing.T) {
	ctx := context.Background()
	def := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "relay", Name: "Relay", Type: flux.APIRelayType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"origin"}, SecretRefs: []string{"vault://token"}, Settings: json.RawMessage(`{"upstream_id":"origin","methods":["POST"],"upstream_path":"/api","auth_mode":"api-key","auth_ref":"vault://token","auth_header":"X-Custom-Key","location_mode":"rewrite","forwarded_headers":true}`)}
	lib := runtime.NewLibrary()
	if e := lib.RegisterHTTPPreparation(func(context.Context, flux.Definition) (int64, error) { return 1, nil }); e != nil {
		t.Fatal(e)
	}
	calls := 0
	do := func(ctx context.Context, id string, rev uint64, origin string, r *http.Request) (*http.Response, error) {
		calls++
		b, e := io.ReadAll(r.Body)
		if e != nil || string(b) != "data" || r.URL.RequestURI() != "/api" || r.Header.Get("X-Custom-Key") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Forwarded-For") != "192.0.2.1" || r.Header.Get("X-Forwarded-Proto") != "https" || r.Header.Get("X-Forwarded-Host") != "example.com" || r.Header.Get("Range") != "" {
			t.Fatalf("unexpected relay request: %v %v %q", r.URL, r.Header, b)
		}
		return &http.Response{StatusCode: 303, ContentLength: 0, Header: http.Header{"Location": {"https://origin.example/api?secret=drop"}, "Set-Cookie": {"bad=1"}, "X-Custom-Key": {"bad"}}, Request: httptest.NewRequest("POST", "https://origin.example/api", nil), Body: http.NoBody}, nil
	}
	if e := lib.RegisterAPIRelay(func(d flux.Definition, p runtime.PreparedHTTP) (runtime.Instance, error) {
		return NewRelay(d.ID, p.Settings, do)
	}); e != nil {
		t.Fatal(e)
	}
	ex := runtime.NewEmbedded(lib)
	defer ex.Close(ctx)
	if e := ex.Apply(ctx, def, 1); e != nil {
		t.Fatal(e)
	}
	route := connectivity.Route{FluxID: "relay", PathPrefix: "/relay", Action: "invoke"}
	send := func(method string, spoof bool, want int) {
		t.Helper()
		r := httptest.NewRequest(method, "https://example.com/relay/ignored?ignored=yes", strings.NewReader("data"))
		r.RemoteAddr = "192.0.2.1:1234"
		r.Header.Set("X-Forwarded-For", "attacker")
		r.Header.Set("Authorization", "Bearer client")
		r.Header.Set("X-Custom-Key", "attacker")
		r.Header.Set("Range", "bytes=0-1")
		if spoof {
			r.Header.Set("Connection", "upgrade")
		}
		// Real listeners admit origin-form paths, not absolute request targets.
		r.URL.Scheme = ""
		r.URL.Host = ""
		r = r.WithContext(runtime.WithAdmittedRoute(r.Context(), route))
		w := httptest.NewRecorder()
		if !ex.DispatchHTTP("relay", 1, w, r) || w.Code != want {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		if want == 303 && (w.Header().Get("Location") != "/relay" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-Custom-Key") != "") {
			t.Fatal(w.Header())
		}
	}
	send("POST", false, 303)
	send("GET", false, 405)
	send("POST", true, 400)
	if calls != 1 {
		t.Fatal(calls)
	}
}
func TestRedirectBoundaries(t *testing.T) {
	r := httptest.NewRequest("GET", "https://origin.example/base/a", nil)
	s := flux.HTTPSettings{LocationMode: "rewrite", PathMode: "replace-prefix", UpstreamPath: "/base", QueryMode: "none"}
	for _, v := range []struct{ in, want string }{{"https://origin.example/base/a?x=y", "/edge/a"}, {"/base", "/edge"}, {"/baseball", ""}, {"https://evil.example/base/a", ""}, {"//origin.example/base/a", ""}, {"/base/../other", ""}, {"/base/%2Fother", ""}} {
		if got := redirectLocation(s, "/edge", v.in, r); got != v.want {
			t.Errorf("%q => %q, want %q", v.in, got, v.want)
		}
	}
}
