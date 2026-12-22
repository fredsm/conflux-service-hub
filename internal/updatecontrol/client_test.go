package updatecontrol

import (
	"strings"
	"testing"
)

func TestDecodeStatusBounds(t *testing.T) {
	if v, e := decodeStatus(strings.NewReader(`{"current":"v1","future_field":true}`)); e != nil || v.Current != "v1" {
		t.Fatalf("compatible response: %+v %v", v, e)
	}
	for _, raw := range []string{`null`, `{"current":"v1"}{}`, `{"current":"v1"}` + strings.Repeat(" ", 1<<20), `{"current":`} {
		if _, e := decodeStatus(strings.NewReader(raw)); e == nil {
			t.Fatal("accepted malformed or oversized response")
		}
	}
}
