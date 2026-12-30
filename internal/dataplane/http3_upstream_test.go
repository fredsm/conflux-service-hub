package dataplane

import (
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

func TestHTTP3PreviewUpstreamConfiguration(t *testing.T) {
	if modes, err := ParseHTTP3UpstreamPreview(""); err != nil || modes != nil {
		t.Fatal("default not disabled")
	}
	modes, err := ParseHTTP3UpstreamPreview("cdn=prefer-h3,origin=require-h3")
	if err != nil || modes["cdn"] != connectivity.HTTPUpstreamPreferH3 || modes["origin"] != connectivity.HTTPUpstreamRequireH3 {
		t.Fatal(modes, err)
	}
	for _, raw := range []string{"cdn=true", "cdn=conventional", "cdn=prefer-h3,cdn=require-h3", "cdn=prefer-h3,", "CDN=require-h3", "cdn =require-h3"} {
		if _, err := ParseHTTP3UpstreamPreview(raw); err == nil {
			t.Fatalf("accepted invalid selection %q", raw)
		}
	}
}
