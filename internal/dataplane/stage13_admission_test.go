package dataplane

import (
	"context"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/reliability"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestStage13ServiceOverloadAndClose(t *testing.T) {
	m := &Manager{requests: reliability.NewGate(1)}
	if !m.requests.Enter() {
		t.Fatal("reserve")
	}
	counters := &listenerCounters{}
	w := httptest.NewRecorder()
	m.handler(store.ListenerPlan{}, counters).ServeHTTP(w, httptest.NewRequest("GET", "https://localhost/", nil))
	if w.Code != 503 || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), "overloaded") || counters.snapshot().Unavailable != 1 {
		t.Fatal(w.Code, w.Body.String(), counters.snapshot())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := m.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if m.requests.Enter() {
		t.Fatal("close reopened admission")
	}
	m.requests.Leave()
	if err := m.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}
