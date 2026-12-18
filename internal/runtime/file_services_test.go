package runtime

import (
	"encoding/json"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

func TestFileServicesRemainUnavailable(t *testing.T) {
	l := NewLibrary()
	seen := 0
	for _, c := range l.Catalog() {
		if flux.IsFileServiceType(c.ID) {
			seen++
			if c.Available { t.Fatal("file service available before runtime implementation") }
			d := flux.Definition{APIVersion:"conflux/v1alpha1",ID:"files",Name:"Files",Type:c.ID,Runtime:flux.Embedded,Enabled:true,
				ResourceRefs:[]string{"share"},Settings:json.RawMessage(`{"share_id":"share","operations":["read"]}`)}
			if _,err := l.Prepare(d); err == nil { t.Fatal("prepared file service") }
		}
	}
	if seen != 3 { t.Fatalf("catalog entries: %d",seen) }
}
