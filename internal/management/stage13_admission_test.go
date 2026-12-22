package management

import (
	"github.com/fredsm/conflux-service-hub/internal/reliability"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStage13ManagementOverload(t *testing.T) {
	gate := reliability.NewGate(1)
	h := &HumanAuth{}
	downstream := 0
	handler := h.LimitRequests(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { downstream++; w.WriteHeader(204) }), gate)
	if !gate.Enter() {
		t.Fatal("reserve")
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "https://localhost/management/v1/system", nil))
	if w.Code != 503 || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), "overloaded") || downstream != 0 {
		t.Fatal(w.Code, w.Body.String())
	}
	gate.Leave()
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "https://localhost/management/v1/system", nil))
	if w.Code != 204 || downstream != 1 || gate.Snapshot().Active != 0 {
		t.Fatal(w.Code, gate.Snapshot())
	}
}
