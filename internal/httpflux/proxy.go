package httpflux

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
)

// Outbound is the only capability available to the adapter. The transport
// resolves the registered origin and rechecks the exact desired revision.
type Outbound func(context.Context, string, uint64, string, *http.Request) (*http.Response, error)
type Proxy struct {
	id       string
	relay    bool
	settings flux.HTTPSettings
	do       Outbound
	running  atomic.Bool
	slots    chan struct{}
}

const stage5RequestCap int64 = 1 << 20
const stage5ResponseCap int64 = 64 << 20

func NewProxy(id string, s flux.HTTPSettings, do Outbound) (*Proxy, error) {
	if id == "" || do == nil || s.MaxConcurrentRequests < 1 || s.MaxConcurrentRequests > 64 {
		return nil, errors.New("invalid proxy configuration")
	}
	return &Proxy{id: id, settings: s, do: do, slots: make(chan struct{}, s.MaxConcurrentRequests)}, nil
}

// NewRelay shares the same bounded engine; relay settings default to a fixed endpoint and no query.
func NewRelay(id string, s flux.HTTPSettings, do Outbound) (*Proxy, error) {
	p, err := NewProxy(id, s, do)
	if err != nil {
		return nil, err
	}
	p.relay = true
	return p, nil
}
func (p *Proxy) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.running.Store(true)
	return nil
}
func (p *Proxy) Stop(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.running.Store(false)
	return nil
}

func fail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code}})
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	lease, ok := runtime.ActiveHTTPLease(r.Context())
	route, admitted := runtime.AdmittedRoute(r.Context())
	if !p.running.Load() || !ok || !admitted || lease.FluxID != p.id || lease.Revision == 0 || route.FluxID != p.id {
		fail(w, 503, "flux_unavailable")
		return
	}
	if !route.MethodAllowed(r.Method) || !slices.Contains(p.settings.Methods, r.Method) {
		fail(w, 405, "method_not_allowed")
		return
	}
	if !validFraming(r) {
		fail(w, 400, "invalid_framing")
		return
	}
	if r.URL == nil || r.URL.RawPath != "" || r.URL.IsAbs() || r.URL.Host != "" {
		fail(w, 400, "invalid_path")
		return
	}
	target, err := mappedPath(p.settings, route.PathPrefix, r.URL.Path)
	if err != nil {
		fail(w, 400, "invalid_path")
		return
	}
	query, err := mappedQuery(p.settings, r.URL.RawQuery)
	if err != nil {
		fail(w, 400, "invalid_query")
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		fail(w, 429, "flux_busy")
		return
	}
	// Stage 5D-F buffers at most the current ingress cap to reject oversized
	// or incomplete requests before any upstream operation. Streaming larger
	// requests and independent idle timeouts arrive in 5J-L.
	limit := min(stage5RequestCap, p.settings.MaxRequestBytes)
	if r.ContentLength > limit {
		fail(w, 413, "request_too_large")
		return
	}
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		defer r.Body.Close()
		body, err = io.ReadAll(io.LimitReader(r.Body, limit+1))
		var tooLarge *http.MaxBytesError
		if int64(len(body)) > limit || errors.As(err, &tooLarge) {
			fail(w, 413, "request_too_large")
			return
		}
		if err != nil || r.ContentLength >= 0 && int64(len(body)) != r.ContentLength {
			fail(w, 400, "invalid_body")
			return
		}
	}
	if len(r.Trailer) != 0 {
		fail(w, 400, "invalid_framing")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(min(p.settings.MaxDurationSeconds, 30))*time.Second)
	defer cancel()
	var reader io.ReadCloser = http.NoBody
	if len(body) > 0 {
		reader = io.NopCloser(bytes.NewReader(body))
	}
	defaults := defaultRequestHeaders
	if p.relay {
		defaults = relayRequestHeaders
	}
	reqHeaders := copyHeaders(r.Header, p.settings.RequestHeaderAllowlist, defaults, false)
	reqHeaders.Del(p.settings.AuthHeader)
	if p.settings.ForwardedHeaders {
		addForwarded(reqHeaders, r, route.PathPrefix)
	}
	if r.Header.Get("Content-Encoding") != "" && reqHeaders.Get("Content-Encoding") == "" {
		fail(w, 400, "unsupported_content_encoding")
		return
	}
	out := &http.Request{Method: r.Method, URL: &url.URL{Path: target, RawQuery: query}, Header: reqHeaders, Body: reader, ContentLength: int64(len(body))}
	// A custom GetBody is intentionally absent, and the secure transport does
	// not follow redirects or use a persistent retry pool.
	resp, err := p.do(ctx, p.id, lease.Revision, p.settings.UpstreamID, out.WithContext(ctx))
	if err != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		if r.Context().Err() != nil {
			return
		}
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
			fail(w, 504, "upstream_timeout")
		} else {
			fail(w, 502, "upstream_unavailable")
		}
		return
	}
	if resp == nil || resp.Body == nil {
		fail(w, 502, "invalid_upstream_response")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 599 {
		fail(w, 502, "invalid_upstream_response")
		return
	}
	noBody := r.Method == "HEAD" || resp.StatusCode == 204 || resp.StatusCode == 304 || resp.StatusCode == 205
	maxResponse := min(stage5ResponseCap, p.settings.MaxResponseBytes)
	if !noBody && resp.ContentLength > maxResponse {
		fail(w, 502, "upstream_response_too_large")
		return
	}
	headers := copyHeaders(resp.Header, p.settings.ResponseHeaderAllowlist, defaultResponseHeaders, true)
	headers.Del(p.settings.AuthHeader)
	if !noBody && resp.Header.Get("Content-Encoding") != "" && headers.Get("Content-Encoding") == "" {
		fail(w, 502, "unsupported_content_encoding")
		return
	}
	if resp.StatusCode == 206 && headers.Get("Content-Range") == "" {
		fail(w, 502, "invalid_upstream_response")
		return
	}
	loc := headers.Values("Location")
	headers.Del("Location")
	if len(loc) == 1 {
		if target := redirectLocation(p.settings, route.PathPrefix, loc[0], resp.Request); target != "" {
			headers.Set("Location", target)
		}
	}
	for k, v := range headers {
		for _, value := range v {
			w.Header().Add(k, value)
		}
	}
	// A gateway serving authenticated clients must not be cached by default.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if resp.ContentLength >= 0 && resp.StatusCode != 204 && resp.StatusCode != 205 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	w.WriteHeader(resp.StatusCode)
	if noBody {
		return
	}
	// Bounded incremental copying is safe for ordinary HTTP responses. Once
	// committed, an incomplete response must abort rather than synthesize a
	// successful chunk terminator or append a JSON error to the payload.
	n, err := io.CopyN(w, resp.Body, maxResponse)
	if err != nil && err != io.EOF {
		panic(http.ErrAbortHandler)
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		panic(http.ErrAbortHandler)
	}
	if n == maxResponse {
		extra, err := io.CopyN(io.Discard, resp.Body, 1)
		if extra != 0 || err != io.EOF {
			panic(http.ErrAbortHandler)
		}
	}
}
