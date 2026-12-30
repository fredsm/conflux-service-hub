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
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
)

// Outbound is the only capability available to the adapter. The transport
// resolves the registered origin and rechecks the exact desired revision.
type Outbound func(context.Context, string, uint64, string, *http.Request) (*http.Response, error)
type Proxy struct {
	id        string
	relay     bool
	settings  flux.HTTPSettings
	do        Outbound
	running   atomic.Bool
	slots     chan struct{}
	metrics   httpCounters
	pipelines runtime.PreparedPipelines
	engine    *processing.Engine
}

// Buffered mode retains the conservative Stage 5D-F safety ceilings.
const bufferedRequestCap int64 = 1 << 20
const bufferedResponseCap int64 = 64 << 20

func NewProxy(id string, s flux.HTTPSettings, do Outbound) (*Proxy, error) {
	if id == "" || do == nil || s.MaxConcurrentRequests < 1 || s.MaxConcurrentRequests > 64 {
		return nil, errors.New("invalid proxy configuration")
	}
	return &Proxy{id: id, settings: s, do: do, slots: make(chan struct{}, s.MaxConcurrentRequests), metrics: httpCounters{started: time.Now().UTC()}}, nil
}

func NewPreparedProxy(id string, p runtime.PreparedHTTP, do Outbound, engine *processing.Engine, relay bool) (*Proxy, error) {
	proxy, err := NewProxy(id, p.Settings, do)
	if err != nil {
		return nil, err
	}
	if (p.Pipelines.Request != nil || p.Pipelines.Response != nil) && (engine == nil || p.Settings.Streaming) {
		return nil, processing.ErrDefinition
	}
	proxy.relay = relay
	proxy.pipelines = p.Pipelines
	proxy.engine = engine
	return proxy, nil
}

// ManagesHTTPBodyLimits marks this trusted adapter as owning ingress limits.
func (p *Proxy) ManagesHTTPBodyLimits() bool { return true }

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
	body, _ := json.Marshal(map[string]any{"error": map[string]string{"code": code}})
	body = append(body, '\n')
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	lease, ok := runtime.CoreHTTPLease(r.Context())
	route, admitted := runtime.AdmittedRoute(r.Context())
	if !p.running.Load() || !ok || !admitted || lease.FluxID != p.id || lease.Revision == 0 || route.FluxID != p.id {
		fail(w, 503, "flux_unavailable")
		return
	}
	obs := p.metrics.begin()
	defer obs.finishTrace(r.Context())
	reject := func(status int, code string) { obs.reject(code); fail(w, status, code) }
	if !route.MethodAllowed(r.Method) || !slices.Contains(p.settings.Methods, r.Method) {
		reject(405, "method_not_allowed")
		return
	}
	if !validFraming(r) {
		reject(400, "invalid_framing")
		return
	}
	if r.URL == nil || r.URL.RawPath != "" || r.URL.IsAbs() || r.URL.Host != "" {
		reject(400, "invalid_path")
		return
	}
	target, err := mappedPath(p.settings, route.PathPrefix, r.URL.Path)
	if err != nil {
		reject(400, "invalid_path")
		return
	}
	query, err := mappedQuery(p.settings, r.URL.RawQuery)
	if err != nil {
		reject(400, "invalid_query")
		return
	}
	if p.pipelines.Response != nil {
		for _, h := range []string{"Range", "If-Range", "If-None-Match", "If-Modified-Since"} {
			if len(r.Header.Values(h)) != 0 {
				reject(400, "processing_range_unsupported")
				return
			}
		}
	}
	select {
	case p.slots <- struct{}{}:
		p.metrics.acquire()
		defer func() { p.metrics.release(); <-p.slots }()
	default:
		reject(429, "flux_busy")
		return
	}
	// Duration covers buffering, upstream connection, upload, response headers
	// and downstream transfer. The actual listener uses per-operation deadlines
	// rather than letting the old fixed 30-second deadline terminate streams.
	deadlineCtx, deadlineCancel := context.WithTimeout(r.Context(), time.Duration(p.settings.MaxDurationSeconds)*time.Second)
	defer deadlineCancel()
	ctx, cancel := context.WithCancelCause(deadlineCtx)
	defer cancel(nil)
	rc := http.NewResponseController(w)
	// Do not let net/http drain an untrusted remainder before sending an error
	// or block the response while an upstream transport owns the request reader.
	if err := rc.EnableFullDuplex(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		reject(500, "stream_control_unavailable")
		return
	}
	if end, ok := ctx.Deadline(); ok {
		if err := rc.SetWriteDeadline(end.Add(2 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			reject(500, "stream_control_unavailable")
			return
		}
	}
	limit := p.settings.MaxRequestBytes
	maxResponse := p.settings.MaxResponseBytes
	if !p.settings.Streaming {
		limit = min(bufferedRequestCap, limit)
		maxResponse = min(bufferedResponseCap, maxResponse)
	}
	requestOutputLimit := limit
	responseOutputLimit := maxResponse
	limit = planInputCap(limit, p.pipelines.Request)
	maxResponse = planInputCap(maxResponse, p.pipelines.Response)
	if p.hasPipelines() {
		release, e := p.engine.ReserveIO(ioReservation(limit, maxResponse, p.pipelines))
		if e != nil {
			reject(429, "flux_busy")
			return
		}
		defer release()
	}
	requestIdle := time.Duration(p.settings.RequestIdleSeconds) * time.Second
	responseIdle := time.Duration(p.settings.ResponseIdleSeconds) * time.Second
	rejectBody := func(status int, code string) {
		markRequestClose(w, r)
		_ = rc.SetReadDeadline(time.Now())
		reject(status, code)
		// Deliver the complete, length-framed rejection before net/http
		// closes the connection. A peer still writing may nevertheless
		// observe a TCP reset; do not drain an untrusted oversized body.
		_ = rc.Flush()
		abortHTTP3Read(r)
	}
	if r.ContentLength > limit {
		rejectBody(413, "request_too_large")
		return
	}
	var buffered []byte
	var reader io.ReadCloser = http.NoBody
	length := int64(0)
	var upload *uploadBody
	if r.Body != nil && r.Body != http.NoBody {
		if end, ok := ctx.Deadline(); ok {
			if err := rc.SetReadDeadline(end); err != nil && !errors.Is(err, http.ErrNotSupported) {
				rejectBody(500, "stream_control_unavailable")
				return
			}
		}
		var raw io.Reader = r.Body
        if r.ProtoMajor == 3 && r.ContentLength > 0 {
            raw = &http3FixedReader{reader:raw,remaining:r.ContentLength}
        }
        upload = newUpload(ctx, cancel, rc, raw, limit, r.ContentLength, requestIdle, &p.metrics.requestBytes)
		defer upload.release()
		if p.settings.Streaming {
			reader = upload
			length = r.ContentLength
		} else {
			body, e := io.ReadAll(upload)
			if e != nil {
				status, code := uploadFailure(e, ctx)
				rejectBody(status, code)
				return
			}
			if len(r.Trailer) != 0 {
				rejectBody(400, "invalid_framing")
				return
			}
			buffered = body
			if len(body) > 0 {
				reader = io.NopCloser(bytes.NewReader(body))
				length = int64(len(body))
			}
		}
	} else if r.ContentLength > 0 {
		rejectBody(400, "invalid_body")
		return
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
		rejectBody(400, "unsupported_content_encoding")
		return
	}
	if p.pipelines.Request != nil {
		if !pipelineMedia(r.Header, p.pipelines.Request.Format()) {
			rejectBody(415, "unsupported_processing_media")
			return
		}
		transformed, e := p.pipelines.Execute(ctx, p.engine, p.pipelines.Request, processing.Request, buffered)
		if e != nil {
			status, code := pipelineError(e, false)
			rejectBody(status, code)
			return
		}
		if int64(len(transformed)) > requestOutputLimit {
			clear(transformed)
			rejectBody(413, "request_too_large")
			return
		}
		// Buffered request content is owned by the transport after dispatch;
		// do not mutate its backing slice while an asynchronous read may finish.
		length = int64(len(transformed))
		reader = http.NoBody
		if length > 0 {
			reader = io.NopCloser(bytes.NewReader(transformed))
		}
		clearRepresentation(reqHeaders)
		reqHeaders.Set("Content-Type", p.pipelines.Request.OutputMediaType())
	}
	if p.pipelines.Response != nil {
		reqHeaders.Set("Accept-Encoding", "identity")
	}
	out := &http.Request{Method: r.Method, URL: &url.URL{Path: target, RawQuery: query}, Header: reqHeaders, Body: reader, ContentLength: length}
	// A custom GetBody is intentionally absent, and the secure transport does
	// not follow redirects or use a persistent retry pool.
	resp, err := p.do(ctx, p.id, lease.Revision, p.settings.UpstreamID, out.WithContext(ctx))
	if err != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		if upload != nil && p.settings.Streaming {
			if e := upload.result(); e != nil && !errors.Is(e, errUploadIncomplete) {
				status, code := uploadFailure(e, ctx)
				rejectBody(status, code)
				return
			}
			if errors.Is(context.Cause(ctx), errRequestIdle) {
				rejectBody(408, "request_timeout")
				return
			}
			// Errors before upload completion must not reuse the client connection.
			select {
			case <-upload.done:
				if upload.result() != nil {
					markRequestClose(w, r)
				}
			default:
				markRequestClose(w, r)
			}
		}
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
			reject(504, "upstream_timeout")
		} else {
			reject(502, "upstream_unavailable")
		}
		return
	}
	if resp == nil || resp.Body == nil {
		if upload != nil && p.settings.Streaming {
			cancel(errUploadIncomplete)
			markRequestClose(w, r)
		}
		reject(502, "invalid_upstream_response")
		return
	}
	defer resp.Body.Close()
	if upload != nil && p.settings.Streaming {
		if e := upload.await(); e != nil {
			status, code := uploadFailure(e, ctx)
			cancel(e)
			rejectBody(status, code)
			return
		}
		if len(r.Trailer) != 0 {
			rejectBody(400, "invalid_framing")
			return
		}
	}
	if ctx.Err() != nil {
		reject(504, "upstream_timeout")
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode > 599 {
		reject(502, "invalid_upstream_response")
		return
	}
	noBody := r.Method == "HEAD" || resp.StatusCode == 204 || resp.StatusCode == 304 || resp.StatusCode == 205
	if !noBody && resp.ContentLength > maxResponse {
		reject(502, "upstream_response_too_large")
		return
	}
	headers := copyHeaders(resp.Header, p.settings.ResponseHeaderAllowlist, defaultResponseHeaders, true)
	headers.Del(p.settings.AuthHeader)
	if !noBody && resp.Header.Get("Content-Encoding") != "" && headers.Get("Content-Encoding") == "" {
		reject(502, "unsupported_content_encoding")
		return
	}
	if resp.StatusCode == 206 && headers.Get("Content-Range") == "" {
		reject(502, "invalid_upstream_response")
		return
	}
	loc := headers.Values("Location")
	headers.Del("Location")
	if len(loc) == 1 {
		if target := redirectLocation(p.settings, route.PathPrefix, loc[0], resp.Request); target != "" {
			headers.Set("Location", target)
		}
	}
	var processed []byte
	if p.pipelines.Response != nil {
		if resp.StatusCode == 206 {
			reject(502, "processing_range_unsupported")
			return
		}
		if !noBody {
			if !pipelineMedia(resp.Header, p.pipelines.Response.Format()) || len(resp.Trailer) != 0 {
				reject(502, "unsupported_processing_media")
				return
			}
			raw, e := collectResponse(ctx, cancel, resp.Body, maxResponse, resp.ContentLength, responseIdle)
			if e != nil {
				status, code := processingResponseReadError(e, ctx)
				reject(status, code)
				return
			}
			if len(resp.Trailer) != 0 {
				clear(raw)
				reject(502, "invalid_upstream_response")
				return
			}
			processed, e = p.pipelines.Execute(ctx, p.engine, p.pipelines.Response, processing.Response, raw)
			clear(raw)
			if e != nil {
				status, code := pipelineError(e, true)
				reject(status, code)
				return
			}
			if int64(len(processed)) > responseOutputLimit {
				clear(processed)
				reject(502, "upstream_response_too_large")
				return
			}
			defer clear(processed)
		}
		if ctx.Err() != nil {
			reject(504, "upstream_timeout")
			return
		}
		clearRepresentation(headers)
		if !noBody || r.Method == "HEAD" {
			headers.Set("Content-Type", p.pipelines.Response.OutputMediaType())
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
	if p.pipelines.Response != nil && !noBody {
		w.Header().Set("Content-Length", strconv.Itoa(len(processed)))
	} else if p.pipelines.Response == nil && resp.ContentLength >= 0 && resp.StatusCode != 204 && resp.StatusCode != 205 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	if err := rc.SetWriteDeadline(nextDeadline(ctx, responseIdle)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		cancel(err)
		panic(http.ErrAbortHandler)
	}
	w.WriteHeader(resp.StatusCode)
	obs.status = resp.StatusCode
	if noBody {
		obs.complete()
		return
	}
	if p.pipelines.Response != nil {
		n, e := w.Write(processed)
		if n > 0 {
			p.metrics.responseBytes.Add(uint64(n))
		}
		if e != nil || n != len(processed) {
			obs.abort(e, ctx)
			panic(http.ErrAbortHandler)
		}
		if e = rc.Flush(); e != nil && !errors.Is(e, http.ErrNotSupported) {
			obs.abort(e, ctx)
			panic(http.ErrAbortHandler)
		}
		obs.complete()
		return
	}
	// In streaming mode send headers immediately, then flush each bounded
	// chunk. After committing headers a limit, timeout, disconnect or framing
	// failure aborts the response instead of returning a successful terminator.
	if p.settings.Streaming {
		if err := rc.Flush(); err != nil {
			obs.abort(err, ctx)
			panic(http.ErrAbortHandler)
		}
	}
	if err := copyResponse(ctx, cancel, rc, w, resp.Body, maxResponse, resp.ContentLength, responseIdle, p.settings.Streaming, &p.metrics.responseBytes); err != nil {
		obs.abort(err, ctx)
		cancel(err)
		panic(http.ErrAbortHandler)
	}
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		obs.abort(err, ctx)
		cancel(err)
		panic(http.ErrAbortHandler)
	}
	obs.complete()
}

func uploadFailure(err error, ctx context.Context) (int, string) {
	switch {
	case errors.Is(err, errRequestLimit):
		return 413, "request_too_large"
	case errors.Is(err, errRequestIdle), errors.Is(context.Cause(ctx), errRequestIdle), errors.Is(err, context.DeadlineExceeded):
		return 408, "request_timeout"
	case errors.Is(err, errUploadIncomplete):
		return 502, "upstream_upload_incomplete"
	default:
		return 400, "invalid_body"
	}
}
