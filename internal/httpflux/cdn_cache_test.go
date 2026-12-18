package httpflux

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

func TestRemoteFreshness(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	p := connectivity.CachePolicy{DefaultTTLSeconds: 30, MaxTTLSeconds: 60}
	for _, tc := range []struct {
		headers map[string]string
		seconds int
		ok      bool
	}{
		{nil, 30, true},
		{map[string]string{"Cache-Control": "public, max-age=120"}, 60, true},
		{map[string]string{"Cache-Control": "max-age=30, s-maxage=10", "Age": "2"}, 8, true},
		{map[string]string{"Cache-Control": "private, max-age=30"}, 0, false},
		{map[string]string{"Cache-Control": "no-store"}, 0, false},
		{map[string]string{"Cache-Control": "no-cache"}, 0, false},
		{map[string]string{"Cache-Control": "max-age=0"}, 0, false},
		{map[string]string{"Cache-Control": "max-age=3,max-age=4"}, 0, false},
		{map[string]string{"Cache-Control": "max-age=5", "Age": "5"}, 0, false},
		{map[string]string{"Vary": "Accept-Encoding"}, 0, false},
		{map[string]string{"Set-Cookie": "secret"}, 0, false},
		{map[string]string{"Date": now.Add(-5 * time.Second).Format(http.TimeFormat)}, 25, true},
		{map[string]string{"Expires": now.Add(9 * time.Second).Format(http.TimeFormat)}, 9, true},
		{map[string]string{"Connection": "cache-control", "Cache-Control": "max-age=60"}, 0, false},
	} {
		h := http.Header{}
		for k, v := range tc.headers {
			h.Set(k, v)
		}
		expiry, ok := remoteFreshness(p, h, now, now)
		if ok != tc.ok || ok && expiry.Sub(now) != time.Duration(tc.seconds)*time.Second {
			t.Fatalf("%v => %v %v", tc, expiry, ok)
		}
	}
}
func TestCacheRequestBypass(t *testing.T) {
	for _, key := range []string{"Range", "If-None-Match", "Cache-Control", "Pragma", "Cookie", "Authorization"} {
		r := httptest.NewRequest("GET", "/file", nil)
		r.Header.Set(key, "x")
		if cacheRequest(r) {
			t.Fatal(key)
		}
	}
	if cacheRequest(httptest.NewRequest("HEAD", "/file", nil)) || !cacheRequest(httptest.NewRequest("GET", "/file", nil)) {
		t.Fatal("method eligibility")
	}
}
