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
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
)

func planJSON(t *testing.T, id string, dir processing.Direction, from, to string) *processing.Plan {
	t.Helper()
	p, err := processing.Compile(processing.Definition{APIVersion: processing.APIVersion, ID: id, Name: id, Directions: []processing.Direction{dir}, InputFormat: processing.JSON, OutputFormat: processing.JSON, Limits: processing.Limits{InputBytes: 1024, IntermediateBytes: 1024, OutputBytes: 1024, DurationMillis: 1000}, Steps: []processing.Step{{ID: "map", Operation: "json-map", Mapping: &processing.MappingConfig{Mode: "construct", Rules: []processing.MappingRule{{Action: "copy", From: &from, Path: &to}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func pipelineLibrary(t *testing.T, plans map[string]*processing.Plan) *runtime.Library {
	t.Helper()
	l := runtime.NewLibrary()
	if err := l.RegisterPipelinePreparation(func(ctx context.Context, id string, rev uint64) (*processing.Plan, error) {
		if rev != 1 || plans[id] == nil {
			return nil, processing.ErrDefinition
		}
		return plans[id], nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := l.RegisterHTTPPreparation(func(context.Context, flux.Definition) (int64, error) { return 1, nil }); err != nil {
		t.Fatal(err)
	}
	return l
}
func TestProxyRequestResponseProcessing(t *testing.T) {
	ctx := context.Background()
	rq := planJSON(t, "request-map", processing.Request, "/watch", "/upstream")
	rs := planJSON(t, "response-map", processing.Response, "/answer", "/result")
	l := pipelineLibrary(t, map[string]*processing.Plan{"request-map": rq, "response-map": rs})
	engine, _ := processing.NewEngine(processing.DefaultMemoryBudget)
	calls := 0
	responseMode := ""
	do := func(ctx context.Context, id string, rev uint64, upstream string, r *http.Request) (*http.Response, error) {
		calls++
		b, e := io.ReadAll(r.Body)
		if e != nil || string(b) != `{"upstream":"gps"}` || r.ContentLength != int64(len(b)) || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.Header.Get("Content-Digest") != "" || r.Header.Get("Accept-Encoding") != "identity" || r.URL.Path != "/route" || rev != 1 || upstream != "origin" {
			t.Fatalf("outbound %q %+v %v", b, r, e)
		}
		body := `{"answer":42}`
		status := 200
		h := http.Header{"Content-Type": {"application/json"}, "ETag": {"old"}, "Content-Digest": {"old"}, "Set-Cookie": {"secret=x"}}
		switch responseMode {
		case "malformed":
			body = `{"wrong":42}`
		case "compressed":
			h.Set("Content-Encoding", "gzip")
		case "partial":
			status = 206
			h.Set("Content-Range", "bytes 0-12/100")
		case "large":
			body = strings.Repeat("x", 1025)
		case "empty":
			status = 204
			body = ""
		}
		return &http.Response{StatusCode: status, Header: h, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	if err := l.RegisterAPIRelay(func(d flux.Definition, p runtime.PreparedHTTP) (runtime.Instance, error) {
		return NewPreparedProxy(d.ID, p, do, engine, true)
	}); err != nil {
		t.Fatal(err)
	}
	def := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "relay", Name: "Relay", Type: flux.APIRelayType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"origin"}, RequestPipeline: "request-map", RequestPipelineRevision: 1, ResponsePipeline: "response-map", ResponsePipelineRevision: 1, Settings: json.RawMessage(`{"upstream_id":"origin","methods":["POST"],"upstream_path":"/route","request_header_allowlist":["Content-Type","Content-Digest"],"response_header_allowlist":["Content-Type","ETag","Content-Digest","Content-Encoding","Content-Range"]}`)}
	ex := runtime.NewEmbedded(l)
	defer ex.Close(ctx)
	if err := ex.Apply(ctx, def, 1); err != nil {
		t.Fatal(err)
	}
	route := connectivity.Route{FluxID: "relay", PathPrefix: "/edge", Action: "invoke"}
	send := func(body, media, rangeHeader string, want int, wantBody string) {
		t.Helper()
		req := httptest.NewRequest("POST", "/edge", strings.NewReader(body))
		req.Header.Set("Content-Type", media)
		req.Header.Set("Content-Digest", "old")
		req.Header.Set("Authorization", "Bearer secret")
		if rangeHeader != "" {
			req.Header.Set("Range", rangeHeader)
		}
		w := httptest.NewRecorder()
		req = req.WithContext(runtime.WithAdmittedRoute(req.Context(), route))
		if !ex.DispatchHTTP("relay", 1, w, req) || w.Code != want {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		if wantBody != "" && w.Body.String() != wantBody {
			t.Fatal(w.Body.String())
		}
		if w.Header().Get("ETag") != "" || w.Header().Get("Content-Digest") != "" || w.Header().Get("Set-Cookie") != "" {
			t.Fatal(w.Header())
		}
	}
	send(`{"watch":"gps"}`, "application/json", "", 200, `{"result":42}`)
	send(`{"wrong":"gps"}`, "application/json", "", 400, "")
	send(`{"watch":"gps"}`, "text/plain", "", 415, "")
	send(`{"watch":"gps"}`, "application/json", "bytes=0-2", 400, "")
	if calls != 1 {
		t.Fatal("invalid request reached upstream", calls)
	}
	for _, mode := range []string{"malformed", "compressed", "partial", "large"} {
		responseMode = mode
		send(`{"watch":"gps"}`, "application/json", "", 502, "")
	}
	responseMode = "empty"
	send(`{"watch":"gps"}`, "application/json", "", 204, "")
	def.RequestPipelineRevision = 2
	if err := ex.Apply(ctx, def, 2); err == nil {
		t.Fatal("missing pinned revision accepted")
	}
	def.RequestPipelineRevision = 1
	def.Settings = json.RawMessage(`{"upstream_id":"origin","methods":["POST"],"upstream_path":"/route","streaming":true}`)
	if err := ex.Apply(ctx, def, 2); err == nil {
		t.Fatal("pipeline enabled on streaming Flux")
	}
}
func TestDirectAndTransform(t *testing.T) {
	ctx := context.Background()
	engine, _ := processing.NewEngine(processing.DefaultMemoryBudget)
	plan := planJSON(t, "direct-map", processing.Direct, "/input", "/output")
	l := pipelineLibrary(t, map[string]*processing.Plan{"direct-map": plan})
	for _, kind := range []string{flux.DirectHandlerType, flux.TransformType} {
		if err := l.RegisterDirect(kind, func(d flux.Definition, p runtime.PreparedDirect) (runtime.Instance, error) {
			return NewDirect(d.ID, p, engine)
		}); err != nil {
			t.Fatal(err)
		}
	}
	ex := runtime.NewEmbedded(l)
	defer ex.Close(ctx)
	direct := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "local", Name: "Local", Type: flux.DirectHandlerType, Runtime: flux.Embedded, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET","HEAD"],"static_format":"json","static_body":"{\"ok\":true}"}`)}
	tr := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "transform", Name: "Transform", Type: flux.TransformType, Runtime: flux.Embedded, Enabled: true, RequestPipeline: "direct-map", RequestPipelineRevision: 1, Settings: json.RawMessage(`{"mode":"process","methods":["POST"]}`)}
	for _, d := range []flux.Definition{direct, tr} {
		if err := ex.Apply(ctx, d, 1); err != nil {
			t.Fatal(err)
		}
	}
	send := func(id, method, body string, admit bool, want int, expected string) {
		t.Helper()
		req := httptest.NewRequest(method, "/local", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if admit {
			req = req.WithContext(runtime.WithAdmittedRoute(req.Context(), connectivity.Route{FluxID: id, PathPrefix: "/local", Action: "invoke"}))
		}
		w := httptest.NewRecorder()
		if !ex.DispatchHTTP(id, 1, w, req) || w.Code != want {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		if want == 200 && w.Body.String() != expected {
			t.Fatal(w.Body.String())
		}
	}
	send("local", "GET", "", true, 200, `{"ok":true}`)
	send("local", "HEAD", "", true, 200, "")
	send("local", "GET", "body", true, 400, "")
	send("transform", "POST", `{"input":17}`, true, 200, `{"output":17}`)
	send("transform", "POST", `{"wrong":17}`, true, 400, "")
	send("transform", "POST", `{"input":17}`, false, 503, "")
	if !ex.HTTPMetrics("transform").Available {
		t.Fatal("no direct metrics")
	}
	if err := ex.Stop(ctx, "transform"); err != nil {
		t.Fatal(err)
	}
	if ex.DispatchHTTP("transform", 1, httptest.NewRecorder(), httptest.NewRequest("POST", "/local", nil)) {
		t.Fatal("stopped Flux dispatched")
	}
}

func TestDirectHashPipeline(t *testing.T) {
	ctx := context.Background()
	plan, err := processing.Compile(processing.Definition{
		APIVersion: processing.APIVersion, ID: "digest", Name: "Digest",
		Directions: []processing.Direction{processing.Direct}, InputFormat: processing.Bytes, OutputFormat: processing.Text,
		Limits: processing.Limits{InputBytes: 1024, IntermediateBytes: 1024, OutputBytes: 128, DurationMillis: 1000},
		Steps:  []processing.Step{{ID: "sha", Operation: "hash", Hash: &processing.HashConfig{Algorithm: "sha256", Encoding: "hex"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	l := pipelineLibrary(t, map[string]*processing.Plan{"digest": plan})
	engine, _ := processing.NewEngine(processing.DefaultMemoryBudget)
	if err := l.RegisterDirect(flux.TransformType, func(d flux.Definition, p runtime.PreparedDirect) (runtime.Instance, error) {
		return NewDirect(d.ID, p, engine)
	}); err != nil {
		t.Fatal(err)
	}
	ex := runtime.NewEmbedded(l)
	defer ex.Close(ctx)
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "hash-service", Name: "Hash", Type: flux.TransformType, Runtime: flux.Embedded, Enabled: true, RequestPipeline: "digest", RequestPipelineRevision: 1, Settings: json.RawMessage(`{"mode":"process","methods":["POST"]}`)}
	if err := ex.Apply(ctx, d, 1); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/digest", strings.NewReader("abc"))
	req.Header.Set("Content-Type", "application/octet-stream")
	req = req.WithContext(runtime.WithAdmittedRoute(req.Context(), connectivity.Route{FluxID: d.ID, PathPrefix: "/digest", Action: "invoke"}))
	w := httptest.NewRecorder()
	if !ex.DispatchHTTP(d.ID, 1, w, req) || w.Code != 200 || w.Body.String() != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" || w.Header().Get("Content-Length") != "64" {
		t.Fatalf("digest response: %d %s %v", w.Code, w.Body.String(), w.Header())
	}
}
