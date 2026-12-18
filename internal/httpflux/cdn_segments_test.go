package httpflux

import (
	"net/http/httptest"
	"testing"
)

func TestSegmentPlan(t *testing.T) {
	const segment = int64(65536)
	q, ok := parseCDNRange("bytes=65530-65541")
	if !ok {
		t.Fatal("parse")
	}
	start, end, spans, ok := segmentPlan(q, 3*segment, segment, 8*segment, segment)
	if !ok || start != 65530 || end != 65541 || len(spans) != 2 || spans[0] != (segmentSpan{0, segment}) || spans[1] != (segmentSpan{segment, segment}) {
		t.Fatalf("%d %d %+v %v", start, end, spans, ok)
	}
	q, _ = parseCDNRange("bytes=-6")
	start, end, spans, ok = segmentPlan(q, segment+4, segment, 2*segment, segment)
	if !ok || start != segment-2 || end != segment+3 || len(spans) != 2 || spans[1].size != 4 {
		t.Fatal("suffix short final segment")
	}
	q, _ = parseCDNRange("bytes=0-")
	if _, _, _, ok = segmentPlan(q, 9*segment, segment, 16*segment, 16*segment); ok {
		t.Fatal("unbounded fanout")
	}
}
func TestRangeCacheEligibility(t *testing.T) {
	r := httptest.NewRequest("GET", "/file", nil)
	r.Header.Set("Range", "bytes=1-4")
	if !rangeCacheRequest(r) {
		t.Fatal("eligible range")
	}
	for _, key := range []string{"If-Range", "If-None-Match", "Cache-Control", "Cookie"} {
		r.Header.Set(key, "x")
		if rangeCacheRequest(r) {
			t.Fatal(key)
		}
		r.Header.Del(key)
	}
	r.Header.Set("Range", "bytes=1-4,8-9")
	if rangeCacheRequest(r) {
		t.Fatal("multipart")
	}
}
