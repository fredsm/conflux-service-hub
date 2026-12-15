package flux

import "testing"

func TestDefinitionValidationCases(t *testing.T) {
	base := Definition{APIVersion: "conflux/v1alpha1", ID: "maps-cdn", Name: "Maps", Type: "cdn", Runtime: Embedded}
	for _, mode := range []Runtime{Embedded, SharedWorker, DedicatedWorker, External} {
		d := base
		d.Runtime = mode
		if err := d.Validate(); err != nil {
			t.Errorf("runtime %s: %v", mode, err)
		}
	}
	for _, tc := range []struct {
		name string
		change func(*Definition)
	}{
		{"version", func(d *Definition) { d.APIVersion = "unknown" }},
		{"id", func(d *Definition) { d.ID = "INVALID" }},
		{"name", func(d *Definition) { d.Name = "" }},
		{"type", func(d *Definition) { d.Type = "../cdn" }},
		{"runtime", func(d *Definition) { d.Runtime = "unknown" }},
		{"settings", func(d *Definition) { d.Settings = []byte("{") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := base
			tc.change(&d)
			if d.Validate() == nil {
				t.Fatal("invalid definition accepted")
			}
		})
	}
}

func TestLibraryReturnsIndependentCatalog(t *testing.T) {
	first := Library()
	first[0].Available = true
	if Library()[0].Available {
		t.Fatal("caller modified shared catalog")
	}
}
