package management

import (
	"net/http/httptest"
	"testing"
)

func TestBootstrapRoutes(t *testing.T) {
	h := Handler("test")
	for _, path := range []string{"/", "/healthz", "/management/v1/system", "/management/v1/library"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || w.Body.Len() == 0 { t.Fatalf("%s: %d", path, w.Code) }
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/management/v1/library", nil))
	if w.Code != 405 { t.Fatalf("unexpected write status %d", w.Code) }
}
