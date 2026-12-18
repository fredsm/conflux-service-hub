package httpflux

import (
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"testing"
)

func TestCDNRemoteRangeValidation(t *testing.T) {
	for _, tc := range []struct {
		request, response string
		n                 int64
		valid             bool
	}{
		{"bytes=2-5", "bytes 2-5/16", 4, true},
		{"bytes=-4", "bytes 12-15/16", 4, true},
		{"bytes=14-", "bytes 14-15/16", 2, true},
		{"bytes=14-99", "bytes 14-15/16", 2, true},
		{"bytes=2-5", "bytes 0-3/16", 0, false},
		{"bytes=2-5", "bytes 2-5/*", 0, false},
		{"bytes=2-5", "bytes 2-5/4", 0, false},
		{"bytes=0-1,3-4", "", 0, false},
	} {
		q, ok := parseCDNRange(tc.request)
		if !ok {
			if tc.valid {
				t.Fatal(tc)
			}
			continue
		}
		n, ok := cdnPartial(tc.response, q)
		if n != tc.n || ok != tc.valid {
			t.Fatalf("%+v: %d %v", tc, n, ok)
		}
	}
}
func TestCDNRemoteValidators(t *testing.T) {
	lease := runtime.HTTPLease{FluxID: "maps", Revision: 1}
	a := cdnTagPrefix(lease, runtime.PreparedCDNSource{ID: "origin-a", Revision: 1})
	b := cdnTagPrefix(lease, runtime.PreparedCDNSource{ID: "origin-b", Revision: 1})
	tag := cdnEncodeTag(a, `"one,two"`)
	if tag == "" || cdnDecodeTag(a, tag) != `"one,two"` || cdnDecodeTag(b, tag) != "" {
		t.Fatal("source isolation failed")
	}
	weak := cdnEncodeTag(a, `W/"weak"`)
	if v, ok := cdnTranslateTags(a, tag+", "+weak); !ok || v != `"one,two", W/"weak"` {
		t.Fatalf("%q %v", v, ok)
	}
	if v, ok := cdnTranslateTags(b, tag); !ok || v != "" {
		t.Fatalf("%q %v", v, ok)
	}
}
