package software

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func testDefinition(r Registry) Definition {
	return Definition{ID: "app", Name: "App", RegistryID: r.ID, RegistryRevision: 1, Enabled: true, Channel: Stable, Trust: TrustPolicy{Mode: RetainOnly}}
}
func TestGitHubDiscovery(t *testing.T) {
	r := Registry{ID: "github", Name: "Github", Provider: GitHub, Repository: "owner/repo", Enabled: true}
	d := testDefinition(r)
	called := 0
	batch, e := Discover(context.Background(), r, d, func(_ context.Context, u string) ([]byte, error) {
		called++
		if u != "https://api.github.com/repos/owner/repo/releases?per_page=30&page=1" {
			t.Fatal(u)
		}
		return []byte(`[
 {"id":1,"tag_name":"custom-2","draft":false,"prerelease":false,"published_at":"2025-01-01T00:00:00Z","assets":[{"id":2,"name":"app-linux-x86_64.tar.gz","size":100,"state":"uploaded"}]},
 {"id":3,"tag_name":"custom-10","draft":false,"prerelease":false,"published_at":"2025-02-01T00:00:00Z","assets":[{"id":4,"name":"app-linux-arm64.tar.gz","size":200,"state":"uploaded","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]},
 {"id":5,"tag_name":"dev","draft":false,"prerelease":true,"published_at":"2025-03-01T00:00:00Z","assets":[]},
 {"id":6,"tag_name":"draft","draft":true,"assets":[]}
 ]`), nil
	})
	if e != nil || called != 1 || len(batch.Candidates) != 2 {
		t.Fatal(batch, e)
	}
	if batch.Candidates[0].Version != "custom-10" || batch.Candidates[0].Assets[0].Platform.Arch != "arm64" || batch.Candidates[1].Assets[0].Platform.Arch != "amd64" {
		t.Fatal(batch)
	}
	a := batch.Candidates[0].Assets[0]
	if len(CompatibleAssets(batch.Candidates[0], Platform{"linux", "arm64"})) != 1 || len(CompatibleAssets(batch.Candidates[0], Platform{"linux", "amd64"})) != 0 {
		t.Fatal("platform selection")
	}
	if a.ClaimedSHA256 != strings.Repeat("a", 64) || a.URL != "" {
		t.Fatal(a)
	}
	first, e := Observe(d, 1, batch.Candidates[0])
	if e != nil {
		t.Fatal(e)
	}
	batch.Candidates[0].Assets[0].Size++
	second, e := Observe(d, 1, batch.Candidates[0])
	if e != nil || first.Release.ID == second.Release.ID {
		t.Fatal("mutable release identity", e)
	}
	d.Channel = Exact
	d.Version = "custom-2"
	_, e = Discover(context.Background(), r, d, func(_ context.Context, u string) ([]byte, error) {
		if u != "https://api.github.com/repos/owner/repo/releases/tags/custom-2" {
			t.Fatal(u)
		}
		return []byte(`{"id":1,"tag_name":"other","assets":[{"id":2,"name":"app","size":1,"state":"uploaded"}]}`), nil
	})
	if !errors.Is(e, ErrNoRelease) {
		t.Fatal(e)
	}
}
func TestManifestAndExplicitDiscovery(t *testing.T) {
	r := Registry{ID: "manifest", Name: "Manifest", Provider: Manifest, Endpoint: "https://releases.example.net/index.json", Enabled: true}
	d := testDefinition(r)
	c := Candidate{SourceID: "source-1", Version: "2025.1", PublishedAt: 100, Assets: []AssetCandidate{{ID: "app", Name: "app-linux-amd64", Platform: Platform{"linux", "amd64"}, Size: 123, URL: "https://releases.example.net/app"}}}
	fetch := func(_ context.Context, u string) ([]byte, error) {
		if u != r.Endpoint {
			t.Fatal(u)
		}
		return json.Marshal(map[string]any{"format": 1, "releases": []Candidate{c}})
	}
	if out, e := Discover(context.Background(), r, d, fetch); e != nil || len(out.Candidates) != 1 {
		t.Fatal(out, e)
	}
	c.Assets[0].URL = "https://different.example.net/app"
	if _, e := Discover(context.Background(), r, d, fetch); !errors.Is(e, ErrInvalid) {
		t.Fatal("cross origin asset", e)
	}
	r.Provider = HTTPS
	r.Endpoint = "https://releases.example.net/app-linux-amd64"
	d.Channel = Exact
	d.Version = "v7"
	out, e := Discover(context.Background(), r, d, func(context.Context, string) ([]byte, error) { t.Fatal("artifact accessed"); return nil, nil })
	if e != nil || len(out.Candidates) != 1 || out.Candidates[0].Assets[0].Size != 0 || out.Candidates[0].Assets[0].Platform.Arch != "amd64" {
		t.Fatal(out, e)
	}
}

type fakeMetadataDNS struct{ ips []netip.Addr }

func (f fakeMetadataDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return f.ips, nil
}
func TestMetadataEgress(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "::1", "::ffff:192.168.1.1", "169.254.169.254", "100.100.100.200", "10.1.2.3", "192.0.2.1", "fd00::1", "64:ff9b::a00:1", "2002:0a00:1::1"} {
		if publicMetadataIP(netip.MustParseAddr(s)) {
			t.Fatal("permitted", s)
		}
	}
	pub := netip.MustParseAddr("1.1.1.1")
	if !publicMetadataIP(pub) {
		t.Fatal("public address denied")
	}
	for _, test := range []struct {
		ips   []netip.Addr
		local map[netip.Addr]bool
	}{{[]netip.Addr{pub, netip.MustParseAddr("10.0.0.1")}, nil}, {[]netip.Addr{pub}, map[netip.Addr]bool{pub: true}}} {
		if _, e := resolveMetadata(context.Background(), fakeMetadataDNS{test.ips}, "example.com", test.local); e == nil {
			t.Fatal("unsafe resolution")
		}
	}
	r := Registry{ID: "github", Name: "GitHub", Provider: GitHub, Repository: "owner/repo"}
	for _, u := range []string{"https://api.github.com/repos/owner/repo/releases/assets/1", "https://other.com/repos/owner/repo/releases?per_page=30&page=1", "https://api.github.com/repos/other/repo/releases?per_page=30&page=1", "https://api.github.com/repos/owner/repo/releases?per_page=30&page=4", "https://api.github.com/repos/owner/repo/releases/tags/../latest"} {
		if _, e := metadataURL(r, u); e == nil {
			t.Fatal("unexpected metadata path", u)
		}
	}
	if _, e := metadataURL(r, "https://api.github.com/repos/owner/repo/releases?per_page=30&page=1"); e != nil {
		t.Fatal(e)
	}
}
