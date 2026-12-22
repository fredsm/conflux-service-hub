package runtime

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/observability"
	"testing"
	"time"
)

type stage13MetricInstance struct{ HTTPMetricsFixture HTTPMetrics }

func (*stage13MetricInstance) Start(_ context.Context) error { return nil }
func (*stage13MetricInstance) Stop(_ context.Context) error  { return nil }
func (i *stage13MetricInstance) HTTPMetrics() HTTPMetrics    { return i.HTTPMetricsFixture }
func TestStage13HTTPSummaryAndLifetimeRates(t *testing.T) {
	e := NewEmbedded(NewLibrary())
	var h observability.Histogram
	h.Record(time.Millisecond)
	m := HTTPMetrics{StartedAt: time.Now().Add(-2 * time.Second), Requests: 2, Completed: 1, RequestBytes: 100, ResponseBytes: 200, Latency: h.Snapshot()}
	inst := &stage13MetricInstance{HTTPMetricsFixture: m}
	e.slots["one"] = &slot{instance: inst, status: Status{State: flux.Running, Revision: 1}}
	e.slots["stopped"] = &slot{instance: inst, status: Status{State: flux.Stopped, Revision: 1}}
	s, ok := e.TryHTTPSummary()
	if !ok || s.Instances != 1 || s.Requests != 2 || s.Latency.Counts[0] != 1 {
		t.Fatal(s, ok)
	}
	v := e.HTTPMetrics("one")
	if v.LifetimeRates == nil || v.LifetimeRates.ResponseBytesPerSecond <= 0 {
		t.Fatal(v)
	}
	if e.HTTPMetrics("stopped").LifetimeRates != nil {
		t.Fatal("stopped lifetime rates")
	}
	e.mu.Lock()
	_, ok = e.TryHTTPSummary()
	e.mu.Unlock()
	if ok {
		t.Fatal("busy snapshot accepted")
	}
}
