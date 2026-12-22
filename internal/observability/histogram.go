// Package observability holds bounded, process-local measurements.
package observability

import (
	"sync/atomic"
	"time"
)

const BucketCount = 12

var latencyBounds = [BucketCount - 1]uint64{1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000, 30000}

// Histogram has fixed disjoint buckets; the last bucket is overflow.
// No labels, allocation or locks on the observation path.
type Histogram struct{ buckets [BucketCount]atomic.Uint64 }
type Latency struct {
	UpperBoundsMs [BucketCount - 1]uint64 `json:"upper_bounds_ms"`
	Counts        [BucketCount]uint64     `json:"counts"`
}

func (h *Histogram) Record(d time.Duration) {
	for i, bound := range latencyBounds {
		if d <= time.Duration(bound)*time.Millisecond {
			h.buckets[i].Add(1)
			return
		}
	}
	h.buckets[BucketCount-1].Add(1)
}
func EmptyLatency() Latency { return Latency{UpperBoundsMs: latencyBounds} }
func (h *Histogram) Snapshot() Latency {
	s := EmptyLatency()
	for i := range s.Counts {
		s.Counts[i] = h.buckets[i].Load()
	}
	return s
}
func (s *Latency) Add(other Latency) {
	for i, n := range other.Counts {
		s.Counts[i] += n
	}
}
