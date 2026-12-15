package management

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDatabaseHealth(t *testing.T) {
	for _, fail := range []bool{false, true} {
		h := HandlerWithDatabase("test", func(context.Context) error {
			if fail {
				return errors.New("private database error")
			}
			return nil
		})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		want := http.StatusOK
		if fail {
			want = http.StatusServiceUnavailable
		}
		if w.Code != want || strings.Contains(w.Body.String(), "private database error") {
			t.Fatalf("unexpected health: %d %s", w.Code, w.Body.String())
		}
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/management/v1/system", nil))
		state := "ready"
		if fail {
			state = "unavailable"
		}
		if !strings.Contains(w.Body.String(), `"database":"`+state+`"`) {
			t.Fatalf("unexpected database status: %s", w.Body.String())
		}
	}
}
