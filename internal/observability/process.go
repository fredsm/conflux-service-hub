package observability

import (
	"runtime"
	"runtime/metrics"
	"sync"
	"time"
)

type Process struct {
	SampledAt            time.Time `json:"sampled_at"`
	MonitorStartedAt     time.Time `json:"monitor_started_at"`
	GoHeapObjectsBytes   uint64    `json:"go_heap_objects_bytes"`
	GoRuntimeMemoryBytes uint64    `json:"go_runtime_memory_bytes"`
	Goroutines           int       `json:"goroutines"`
	GOMAXPROCS           int       `json:"gomaxprocs"`
	GCCycles             uint64    `json:"gc_cycles"`
	RSSBytes             *uint64   `json:"rss_bytes,omitempty"`
	CPUSeconds           *float64  `json:"cpu_seconds,omitempty"`
	CPUPercentOneCore    *float64  `json:"cpu_percent_one_core,omitempty"`
	CPUIntervalSeconds   *float64  `json:"cpu_interval_seconds,omitempty"`
}

// Sampler caches expensive process sampling for one second. No daemon,
// background goroutine or metrics persistence is required.
type Sampler struct {
	mu      sync.Mutex
	started time.Time
	last    time.Time
	value   Process
}

func (s *Sampler) Sample() Process {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !s.last.IsZero() && now.Sub(s.last) < time.Second {
		return s.value
	}
	if s.started.IsZero() {
		s.started = now
	}
	samples := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/memory/classes/total:bytes"}, {Name: "/gc/cycles/total:gc-cycles"}}
	metrics.Read(samples)
	uintValue := func(i int) uint64 {
		if samples[i].Value.Kind() == metrics.KindUint64 {
			return samples[i].Value.Uint64()
		}
		return 0
	}
	rss, cpu := processOS()
	v := Process{SampledAt: now.UTC(), MonitorStartedAt: s.started.UTC(), GoHeapObjectsBytes: uintValue(0), GoRuntimeMemoryBytes: uintValue(1), GCCycles: uintValue(2), Goroutines: runtime.NumGoroutine(), GOMAXPROCS: runtime.GOMAXPROCS(0), RSSBytes: rss, CPUSeconds: cpu}
	if cpu != nil && s.value.CPUSeconds != nil && !s.last.IsZero() && *cpu >= *s.value.CPUSeconds {
		interval := now.Sub(s.last).Seconds()
		percent := 100 * (*cpu - *s.value.CPUSeconds) / interval
		v.CPUIntervalSeconds = &interval
		v.CPUPercentOneCore = &percent
	}
	s.last, s.value = now, v
	return v
}
