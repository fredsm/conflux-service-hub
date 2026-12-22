package runtime

import (
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/observability"
	"time"
)

// HTTPMetrics contains only bounded, process-local counters, with no request
// URL, identity, header, credential, payload or raw error labels.
type HTTPMetrics struct {
	Latency                 observability.Latency `json:"latency"`
	StartedAt               time.Time             `json:"started_at"`
	Requests                uint64                `json:"requests"`
	Active                  uint64                `json:"active"`
	Peak                    uint64                `json:"peak"`
	Completed               uint64                `json:"completed"`
	Rejected                uint64                `json:"rejected"`
	Aborted                 uint64                `json:"aborted"`
	Busy                    uint64                `json:"busy"`
	Timeouts                uint64                `json:"timeouts"`
	RequestLimit            uint64                `json:"request_limit"`
	ResponseLimit           uint64                `json:"response_limit"`
	UpstreamFailures        uint64                `json:"upstream_failures"`
	RequestBytes            uint64                `json:"request_bytes"`
	ResponseBytes           uint64                `json:"response_bytes"`
	Response2xx             uint64                `json:"response_2xx"`
	Response3xx             uint64                `json:"response_3xx"`
	Response4xx             uint64                `json:"response_4xx"`
	Response5xx             uint64                `json:"response_5xx"`
	DurationMilliseconds    uint64                `json:"duration_milliseconds"`
	CacheHits               uint64                `json:"cache_hits"`
	CacheMisses             uint64                `json:"cache_misses"`
	CacheStores             uint64                `json:"cache_stores"`
	CacheBypasses           uint64                `json:"cache_bypasses"`
	CacheRangeHits          uint64                `json:"cache_range_hits"`
	CacheRangeFills         uint64                `json:"cache_range_fills"`
	CacheRevalidations      uint64                `json:"cache_revalidations"`
	CacheEntries            uint64                `json:"cache_entries"`
	CachePending            uint64                `json:"cache_pending"`
	CacheReservedBytes      uint64                `json:"cache_reserved_bytes"`
	CacheEvictions          uint64                `json:"cache_evictions"`
	CacheExpirations        uint64                `json:"cache_expirations"`
	CacheLocalInvalidations uint64                `json:"cache_local_invalidations"`
	CachePurges             uint64                `json:"cache_purges"`
	CacheEnabled            bool                  `json:"cache_enabled"`
	CDNSources              []CDNSourceMetrics    `json:"cdn_sources,omitempty"`
}

// CDNSourceMetrics is indexed by configured source order, never request path.
type CDNSourceMetrics struct {
	ResourceID string `json:"resource_id"`
	Kind       string `json:"kind"`
	Revision   int64  `json:"revision"`
	Attempts   uint64 `json:"attempts"`
	Misses     uint64 `json:"misses"`
	Completed  uint64 `json:"completed"`
	Failures   uint64 `json:"failures"`
}

// HTTPMetricsView is tied to the observed instance, never a stale desired
// configuration. Replacing that instance resets its counters.
type HTTPMetricsView struct {
	ObservedRevision uint64       `json:"observed_revision"`
	State            string       `json:"state"`
	Available        bool         `json:"available"`
	SampledAt        time.Time    `json:"sampled_at"`
	LifetimeRates    *HTTPRates   `json:"lifetime_rates,omitempty"`
	Counters         *HTTPMetrics `json:"counters,omitempty"`
}

func (e *EmbeddedExecutor) HTTPMetrics(id string) HTTPMetricsView {
	e.mu.Lock()
	defer e.mu.Unlock()
	view := HTTPMetricsView{SampledAt: time.Now().UTC(), State: "unavailable"}
	s := e.slots[id]
	if s == nil {
		return view
	}
	view.ObservedRevision = s.status.Revision
	view.State = string(s.status.State)
	source, ok := s.instance.(interface{ HTTPMetrics() HTTPMetrics })
	if !ok {
		return view
	}
	metrics := source.HTTPMetrics()
	view.Counters = &metrics
	if s.status.State == flux.Running {
		view.LifetimeRates = rateFor(metrics, view.SampledAt)
	}
	view.Available = true
	return view
}

// Purge only the exact observed running revision, not a stale runtime or
// another Flux using the same cache policy.
func (e *EmbeddedExecutor) PurgeCDNCache(id string, revision uint64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.slots[id]
	if s == nil || s.status.Revision != revision || s.status.State != flux.Running {
		return false
	}
	p, ok := s.instance.(interface{ PurgeCache() bool })
	return ok && p.PurgeCache()
}

type HTTPRates struct {
	RequestsPerSecond      float64 `json:"requests_per_second"`
	RequestBytesPerSecond  float64 `json:"request_bytes_per_second"`
	ResponseBytesPerSecond float64 `json:"response_bytes_per_second"`
}

func rateFor(m HTTPMetrics, now time.Time) *HTTPRates {
	if m.StartedAt.IsZero() || now.Sub(m.StartedAt) < time.Second {
		return nil
	}
	seconds := now.Sub(m.StartedAt).Seconds()
	return &HTTPRates{float64(m.Requests) / seconds, float64(m.RequestBytes) / seconds, float64(m.ResponseBytes) / seconds}
}

// HTTPSummary covers only currently running observed embedded instances.
// Counters reset with replacement/stop; this is not a durable total.
type HTTPSummary struct {
	Instances        int                   `json:"instances"`
	RateInstances    int                   `json:"rate_instances"`
	SumLifetimeRates HTTPRates             `json:"sum_lifetime_rates"`
	Requests         uint64                `json:"requests"`
	Active           uint64                `json:"active"`
	Completed        uint64                `json:"completed"`
	Rejected         uint64                `json:"rejected"`
	Aborted          uint64                `json:"aborted"`
	RequestBytes     uint64                `json:"request_bytes"`
	ResponseBytes    uint64                `json:"response_bytes"`
	Latency          observability.Latency `json:"latency"`
}

func (e *EmbeddedExecutor) TryHTTPSummary() (HTTPSummary, bool) {
	out := HTTPSummary{Latency: observability.EmptyLatency()}
	if !e.mu.TryLock() {
		return out, false
	}
	defer e.mu.Unlock()
	for _, s := range e.slots {
		if s.status.State != flux.Running {
			continue
		}
		src, ok := s.instance.(interface{ HTTPMetrics() HTTPMetrics })
		if !ok {
			continue
		}
		m := src.HTTPMetrics()
		out.Instances++
		out.Requests += m.Requests
		out.Active += m.Active
		out.Completed += m.Completed
		out.Rejected += m.Rejected
		out.Aborted += m.Aborted
		out.RequestBytes += m.RequestBytes
		out.ResponseBytes += m.ResponseBytes
		out.Latency.Add(m.Latency)
		if rates := rateFor(m, time.Now()); rates != nil {
			out.RateInstances++
			out.SumLifetimeRates.RequestsPerSecond += rates.RequestsPerSecond
			out.SumLifetimeRates.RequestBytesPerSecond += rates.RequestBytesPerSecond
			out.SumLifetimeRates.ResponseBytesPerSecond += rates.ResponseBytesPerSecond
		}
	}
	return out, true
}
