package observability

import (
	"sync"
	"testing"
	"time"
)

func TestLatencyBuckets(t *testing.T) {
	var h Histogram
	for _, d := range []time.Duration{time.Microsecond, time.Millisecond, time.Millisecond + 1, 5 * time.Millisecond, 30 * time.Second, 30*time.Second + 1} {
		h.Record(d)
	}
	s := h.Snapshot()
	if s.Counts[0] != 2 || s.Counts[1] != 2 || s.Counts[10] != 1 || s.Counts[11] != 1 {
		t.Fatal(s)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				h.Record(20 * time.Millisecond)
			}
		}()
	}
	wg.Wait()
	if h.Snapshot().Counts[3] != 2000 {
		t.Fatal("lost observations")
	}
}
func TestProcessSampleCache(t *testing.T) {
	var s Sampler
	a, b := s.Sample(), s.Sample()
	if a.SampledAt != b.SampledAt || a.Goroutines < 1 || a.GOMAXPROCS < 1 || a.CPUPercentOneCore != nil {
		t.Fatal(a, b)
	}
}
