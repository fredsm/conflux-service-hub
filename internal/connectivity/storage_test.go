package connectivity

import "testing"

func TestStorageAndCachePolicyContracts(t *testing.T) {
	legacy := Storage{Root: "/srv/conflux/maps"}
	if !legacy.Valid() || legacy.Mode() != StorageLocal {
		t.Fatal("legacy storage rejected")
	}
	for _, s := range []Storage{{Root: "/"}, {Root: "/srv/../etc"}, {Root: "/srv/maps", Backend: "unknown"}} {
		if s.Valid() {
			t.Fatalf("accepted %#v", s)
		}
	}
	for _, n := range []string{"", "/obj", "../obj", "a/../b", "a//b", "a/", "a/%2e%2e", "a\\b"} {
		if ValidObjectPath(n) {
			t.Fatalf("accepted %q", n)
		}
	}
	if !ValidObjectPath("maps/usa.pmtiles") {
		t.Fatal("canonical file rejected")
	}
	p := CachePolicy{Mode: CacheDisk, MaxBytes: 32 << 20, MaxObjectBytes: 8 << 20, DefaultTTLSeconds: 60, MaxTTLSeconds: 3600, CacheRanges: true, SegmentBytes: 1 << 20}
	d := Definition{ID: "map-cache", Name: "Maps", Kind: CachePolicyKind, Configuration: Configuration{CachePolicy: &p}}
	if d.Validate() != nil || ValidateGraph([]Definition{d}) != nil {
		t.Fatal("valid cache policy rejected")
	}
	p.SegmentBytes = 3 << 20
	if d.Validate() == nil {
		t.Fatal("non power-of-two segment accepted")
	}
	p.SegmentBytes = 1 << 20
	p.Mode = CacheMemory
	if d.Validate() == nil {
		t.Fatal("memory range cache accepted")
	}
	p.Mode = CacheDisk
	d.Storage = &legacy
	if d.Validate() == nil {
		t.Fatal("mixed union accepted")
	}
}
