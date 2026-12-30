package httpflux

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type cdnDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
	err      error
}

func (w *cdnDeadlineRecorder) SetReadDeadline(t time.Time) error { w.deadline = t; return w.err }

func TestCDNHTTP3BodylessProof(t *testing.T) {
	for _, tc := range []struct {
		name         string
		size         int64
		body         string
		trailers     bool
		deadlineErr  error
		shape, empty bool
	}{
		{"omitted length", -1, "", false, nil, true, true},
		{"explicit zero", 0, "", false, nil, true, true},
		{"unknown payload", -1, "x", false, nil, true, false},
		{"zero with payload", 0, "x", false, nil, true, false},
		{"known payload", 1, "x", false, nil, false, false},
		{"trailers", 0, "", true, nil, false, false},
		{"no deadline", 0, "", false, errors.New("unsupported"), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://localhost/maps/test", nil)
			r.ProtoMajor = 3
			r.ContentLength = tc.size
			r.Body = io.NopCloser(strings.NewReader(tc.body))
			if tc.trailers {
				r.Trailer = http.Header{"X-Trailer": []string{"x"}}
			}
			w := &cdnDeadlineRecorder{ResponseRecorder: httptest.NewRecorder(), err: tc.deadlineErr}
			if got := cdnBodyShape(r); got != tc.shape {
				t.Fatal("shape", got)
			}
			if tc.shape {
				if got := cdnConfirmHTTP3Empty(w, r, 1); got != tc.empty {
					t.Fatal("empty", got)
				}
				if w.deadline.IsZero() {
					t.Fatal("missing deadline")
				}
				if tc.empty && (r.ContentLength != 0 || r.Body != http.NoBody) {
					t.Fatal("not normalized")
				}
			}
		})
	}
	r := httptest.NewRequest("GET", "https://localhost/maps/test", nil)
	r.ProtoMajor = 1
	r.ContentLength = 0
	r.Body = io.NopCloser(strings.NewReader(""))
	if cdnBodyShape(r) {
		t.Fatal("TCP policy changed")
	}
}
