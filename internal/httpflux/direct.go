package httpflux

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
)

// Direct executes compiled in-process operations. It holds no store, network,
// raw credential or outbound transport handle; keyed plans use a scoped
// operation-only capability checked against the admitted runtime lease.
type Direct struct {
	id        string
	settings  flux.DirectSettings
	pipelines runtime.PreparedPipelines
	engine    *processing.Engine
	running   atomic.Bool
	slots     chan struct{}
	metrics   httpCounters
}

func NewDirect(id string, p runtime.PreparedDirect, engine *processing.Engine) (*Direct, error) {
	if id == "" || engine == nil || p.Settings.MaxConcurrentRequests < 1 || p.Settings.MaxConcurrentRequests > 64 || p.Settings.Mode == "process" && p.Pipelines.Request == nil {
		return nil, processing.ErrDefinition
	}
	return &Direct{id: id, settings: p.Settings, pipelines: p.Pipelines, engine: engine, slots: make(chan struct{}, p.Settings.MaxConcurrentRequests), metrics: httpCounters{started: time.Now().UTC()}}, nil
}
func (d *Direct) ManagesHTTPBodyLimits() bool      { return true }
func (d *Direct) HTTPMetrics() runtime.HTTPMetrics { return d.metrics.snapshot() }
func (d *Direct) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.running.Store(true)
	return nil
}
func (d *Direct) Stop(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.running.Store(false)
	return nil
}
func (d *Direct) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	lease, ok := runtime.ActiveHTTPLease(r.Context())
	route, admitted := runtime.AdmittedRoute(r.Context())
	if !d.running.Load() || !ok || !admitted || lease.FluxID != d.id || lease.Revision == 0 || route.FluxID != d.id {
		fail(w, 503, "flux_unavailable")
		return
	}
	obs := d.metrics.begin()
	defer obs.finishTrace(r.Context())
	reject := func(n int, code string) { obs.reject(code); fail(w, n, code) }
	if !route.MethodAllowed(r.Method) || !slices.Contains(d.settings.Methods, r.Method) {
		reject(405, "method_not_allowed")
		return
	}
	if !validFraming(r) {
		reject(400, "invalid_framing")
		return
	}
	for _, h := range []string{"Range", "If-Range"} {
		if len(r.Header.Values(h)) != 0 {
			reject(400, "processing_range_unsupported")
			return
		}
	}
	select {
	case d.slots <- struct{}{}:
		d.metrics.acquire()
		defer func() { d.metrics.release(); <-d.slots }()
	default:
		reject(429, "flux_busy")
		return
	}
	deadline, stop := context.WithTimeout(r.Context(), time.Duration(d.settings.MaxDurationSeconds)*time.Second)
	defer stop()
	ctx, cancel := context.WithCancelCause(deadline)
	defer cancel(nil)
	rc := http.NewResponseController(w)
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
	rejectBody := func(n int, code string) {
		w.Header().Set("Connection", "close")
		_ = rc.SetReadDeadline(time.Now())
		reject(n, code)
		_ = rc.Flush()
	}
	var result []byte
	var media string
	limit := planInputCap(d.settings.MaxRequestBytes, d.pipelines.Request)
	reservation := ioReservation(limit, d.settings.MaxResponseBytes, d.pipelines)
	if d.pipelines.Request == nil {
		reservation += len(d.settings.StaticBody)
	}
	release, err := d.engine.ReserveIO(reservation)
	if err != nil {
		rejectBody(429, "flux_busy")
		return
	}
	defer release()
	if d.settings.Mode == "static" {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			rejectBody(400, "unexpected_request_body")
			return
		}
		result = []byte(d.settings.StaticBody)
		media = "text/plain; charset=utf-8"
		if d.settings.StaticFormat == processing.JSON {
			media = "application/json"
		}
	} else {
		if r.ContentLength > limit {
			rejectBody(413, "request_too_large")
			return
		}
		plan := d.pipelines.Request
		if !pipelineMedia(r.Header, plan.Format()) {
			rejectBody(415, "unsupported_processing_media")
			return
		}
		var raw []byte
		if r.Body != nil && r.Body != http.NoBody {
			upload := newUpload(ctx, cancel, rc, r.Body, limit, r.ContentLength, time.Duration(d.settings.RequestIdleSeconds)*time.Second, &d.metrics.requestBytes)
			defer upload.release()
			raw, err = io.ReadAll(upload)
			if err != nil {
				n, code := uploadFailure(err, ctx)
				rejectBody(n, code)
				return
			}
			if len(r.Trailer) != 0 {
				clear(raw)
				rejectBody(400, "invalid_framing")
				return
			}
		} else if r.ContentLength > 0 {
			rejectBody(400, "invalid_body")
			return
		}
		result, err = d.pipelines.Execute(ctx, d.engine, plan, d.pipelines.RequestDirection, raw)
		clear(raw)
		if err != nil {
			n, code := pipelineError(err, false)
			rejectBody(n, code)
			return
		}
		media = plan.OutputMediaType()
	}
	defer func() { clear(result) }()
	if d.pipelines.Response != nil {
		next, e := d.pipelines.Execute(ctx, d.engine, d.pipelines.Response, processing.Response, result)
		if e != nil {
			n, code := pipelineError(e, false)
			reject(n, code)
			return
		}
		clear(result)
		result = next
		media = d.pipelines.Response.OutputMediaType()
	}
	if int64(len(result)) > d.settings.MaxResponseBytes {
		reject(413, "response_too_large")
		return
	}
	if ctx.Err() != nil {
		reject(408, "request_timeout")
		return
	}
	if err := rc.SetWriteDeadline(nextDeadline(ctx, time.Duration(d.settings.ResponseIdleSeconds)*time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		reject(500, "stream_control_unavailable")
		return
	}
	w.Header().Set("Content-Type", media)
	w.Header().Set("Content-Length", strconv.Itoa(len(result)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(200)
	obs.status = 200
	if r.Method != "HEAD" {
		n, e := w.Write(result)
		d.metrics.responseBytes.Add(uint64(n))
		if e != nil || n != len(result) {
			obs.abort(e, ctx)
			panic(http.ErrAbortHandler)
		}
	}
	if e := rc.Flush(); e != nil && !errors.Is(e, http.ErrNotSupported) {
		obs.abort(e, ctx)
		panic(http.ErrAbortHandler)
	}
	obs.complete()
}
