package httpflux

import (
	"testing"
	"time"
)

func TestStage13LatencyObservation(t *testing.T) {
	var m httpCounters
	o := m.begin()
	o.start = time.Now().Add(-2 * time.Millisecond)
	o.complete()
	o.finish()
	o = m.begin()
	o.start = time.Now().Add(-31 * time.Second)
	o.reject("flux_busy")
	o.finish()
	s := m.snapshot()
	var count uint64
	for _, n := range s.Latency.Counts {
		count += n
	}
	if count != 2 || s.Latency.Counts[11] != 1 || s.Completed != 1 || s.Rejected != 1 || s.Busy != 1 {
		t.Fatal(s)
	}
}
