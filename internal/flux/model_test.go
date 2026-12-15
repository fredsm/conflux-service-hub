package flux

import "testing"

func TestDefinition(t *testing.T) {
	d := Definition{APIVersion: "conflux/v1alpha1", ID: "maps-cdn", Name: "Maps CDN", Type: "cdn", Runtime: Embedded}
	if err := d.Validate(); err != nil { t.Fatal(err) }
	d.ID = "../escape"
	if d.Validate() == nil { t.Fatal("accepted invalid ID") }
}

func TestLibraryUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Library() {
		if seen[c.ID] || c.Available { t.Fatalf("invalid catalog entry: %+v", c) }
		seen[c.ID] = true
	}
}
