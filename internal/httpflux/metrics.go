package httpflux

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"github.com/fredsm/conflux-service-hub/internal/observability"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
)

type httpCounters struct {
	started                                                                                                             time.Time
	latency                                                                                                             observability.Histogram
	requests, active, peak, completed, rejected, aborted, busy, timeouts, requestLimit, responseLimit, upstreamFailures atomic.Uint64
	requestBytes, responseBytes, response2xx, response3xx, response4xx, response5xx, duration                           atomic.Uint64
}

func (m *httpCounters) snapshot() runtime.HTTPMetrics {
	return runtime.HTTPMetrics{StartedAt: m.started, Requests: m.requests.Load(), Active: m.active.Load(), Peak: m.peak.Load(), Completed: m.completed.Load(), Rejected: m.rejected.Load(), Aborted: m.aborted.Load(), Busy: m.busy.Load(), Timeouts: m.timeouts.Load(), RequestLimit: m.requestLimit.Load(), ResponseLimit: m.responseLimit.Load(), UpstreamFailures: m.upstreamFailures.Load(), RequestBytes: m.requestBytes.Load(), ResponseBytes: m.responseBytes.Load(), Response2xx: m.response2xx.Load(), Response3xx: m.response3xx.Load(), Response4xx: m.response4xx.Load(), Response5xx: m.response5xx.Load(), DurationMilliseconds: m.duration.Load(), Latency: m.latency.Snapshot()}
}
func (p *Proxy) HTTPMetrics() runtime.HTTPMetrics { return p.metrics.snapshot() }
func (m *httpCounters) acquire() {
	n := m.active.Add(1)
	for previous := m.peak.Load(); n > previous; previous = m.peak.Load() {
		if m.peak.CompareAndSwap(previous, n) {
			break
		}
	}
}
func (m *httpCounters) release() { m.active.Add(^uint64(0)) }

type observation struct {
	m             *httpCounters
	start         time.Time
	outcome, code string
	status        int
}

func (m *httpCounters) begin() *observation {
	m.requests.Add(1)
	return &observation{m: m, start: time.Now(), outcome: "aborted"}
}
func (o *observation) reject(code string) { o.outcome = "rejected"; o.code = code }
func (o *observation) complete()          { o.outcome = "completed" }
func (o *observation) abort(err error, ctx context.Context) {
	o.outcome = "aborted"
	var ne net.Error
	switch {
	case errors.Is(err, errResponseLimit):
		o.code = "upstream_response_too_large"
	case errors.Is(context.Cause(ctx), errResponseIdle), errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		o.code = "response_timeout"
	}
}
func (o *observation) finish() time.Duration {
	m := o.m
	elapsed := time.Since(o.start)
	m.duration.Add(uint64(elapsed.Milliseconds()))
	m.latency.Record(elapsed)
	switch o.code {
	case "flux_busy":
		m.busy.Add(1)
	case "request_too_large":
		m.requestLimit.Add(1)
	case "upstream_response_too_large", "cdn_response_too_large":
		m.responseLimit.Add(1)
	case "request_timeout", "upstream_timeout", "response_timeout":
		m.timeouts.Add(1)
	case "upstream_unavailable", "invalid_upstream_response", "upstream_upload_incomplete", "origin_unavailable", "invalid_origin_response", "origin_rejected":
		m.upstreamFailures.Add(1)
	}
	switch o.status / 100 {
	case 2:
		m.response2xx.Add(1)
	case 3:
		m.response3xx.Add(1)
	case 4:
		m.response4xx.Add(1)
	case 5:
		m.response5xx.Add(1)
	}
	// Publish terminal outcomes last so a snapshot that observes completion
	// also observes the associated response and error counters.
	switch o.outcome {
	case "completed":
		m.completed.Add(1)
	case "rejected":
		m.rejected.Add(1)
	default:
		m.aborted.Add(1)
	}
	return elapsed
}

func (o *observation) finishTrace(ctx context.Context) {
	elapsed := o.finish()
	diagnostics.Trace(ctx, "http", o.outcome, elapsed, o.status, 0)
}
