package httpflux

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestHTTP3FixedReader(t *testing.T) {
	for _, tc := range []struct {
		body   string
		length int64
		ok     bool
	}{{"abc", 3, true}, {"abcX", 3, false}, {"ab", 3, false}, {"", 0, true}, {"x", 0, false}} {
		rd := &http3FixedReader{reader: strings.NewReader(tc.body), remaining: tc.length}
		got, e := io.ReadAll(rd)
		if tc.ok && (e != nil || string(got) != tc.body) {
			t.Fatalf("%+v: %q %v", tc, got, e)
		}
		if !tc.ok && !errors.Is(e, io.ErrUnexpectedEOF) {
			t.Fatalf("%+v accepted: %q %v", tc, got, e)
		}
	}
	// TCP never receives a second body probe and remains unchanged.
	r := &http.Request{ProtoMajor: 1, ContentLength: 0}
	rd := strings.NewReader("unread")
	if got, ok := http3FileReader(r, rd); !ok || got != rd || rd.Len() != 6 {
		t.Fatal("TCP reader changed")
	}
	for _, body := range []string{"", "x"} {
		r := &http.Request{ProtoMajor: 3, ContentLength: -1}
		got, ok := http3FileReader(r, strings.NewReader(body))
		if body == "" && (!ok || got != http.NoBody || r.ContentLength != 0) {
			t.Fatal("empty H3 body not normalized")
		}
		if body != "" && ok {
			t.Fatal("unknown nonempty fixed-length body accepted")
		}
	}
}
