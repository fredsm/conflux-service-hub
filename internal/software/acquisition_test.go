package software

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestArtifactVerification(t *testing.T) {
	digest, n, e := ArtifactDigest(bytes.NewReader([]byte("example")), 7)
	if e != nil || n != 7 || !ValidDigest(digest) {
		t.Fatal(n, e)
	}
	if _, _, e = ArtifactDigest(strings.NewReader("example"), 6); e == nil {
		t.Fatal("oversized body")
	}
	a := AssetCandidate{ID: "linux", Name: "app-linux-amd64", Platform: Platform{"linux", "amd64"}, Size: n}
	c := Candidate{SourceID: "v1", Version: "v1", Assets: []AssetCandidate{a}}
	req := AcquisitionRequest{SoftwareID: "app", Revision: 1, ReleaseID: strings.Repeat("a", 64), AssetID: a.ID}
	d := Definition{ID: "app", Trust: TrustPolicy{Mode: RetainOnly}}
	if got := VerifyAcquisition(d, c, a, req, digest, n, nil); got.Outcome != OutcomeRetained {
		t.Fatal(got)
	}
	d.Trust = TrustPolicy{Mode: PinnedDigest, SHA256: digest}
	if got := VerifyAcquisition(d, c, a, req, digest, n, nil); got.Outcome != OutcomeIntegrity {
		t.Fatal(got)
	}
	if got := VerifyAcquisition(d, c, a, req, strings.Repeat("b", 64), n, nil); got.Outcome != OutcomeQuarantined {
		t.Fatal(got)
	}
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	d.Trust = TrustPolicy{Mode: SignedManifest, Key: &CredentialPin{RecordID: "key", Version: 1}}
	raw, e := json.Marshal(SignedArtifactManifest{1, d.ID, c.Version, a.ID, a.Platform, n, digest})
	if e != nil {
		t.Fatal(e)
	}
	req.Proof = &Proof{Manifest: raw, Signature: ed25519.Sign(priv, raw)}
	if got := VerifyAcquisition(d, c, a, req, digest, n, pub); got.Outcome != OutcomeSigned {
		t.Fatal(got)
	}
	c.Version = "v2"
	if got := VerifyAcquisition(d, c, a, req, digest, n, pub); got.Outcome != OutcomeQuarantined {
		t.Fatal("unbound version", got)
	}
	c.Version = "v1"
	req.Proof.Signature[0] ^= 1
	if got := VerifyAcquisition(d, c, a, req, digest, n, pub); got.Outcome != OutcomeQuarantined {
		t.Fatal("tampered signature", got)
	}
}
func TestArtifactURLBoundaries(t *testing.T) {
	r := Registry{ID: "github", Name: "GitHub", Provider: GitHub, Repository: "owner/repo"}
	raw, e := artifactURL(r, AssetCandidate{ID: "42", URL: "https://evil.example"})
	if e != nil || raw != "https://api.github.com/repos/owner/repo/releases/assets/42" {
		t.Fatal(raw, e)
	}
	for _, raw := range []string{"https://release-assets.githubusercontent.com/x?sig=123", "https://objects.githubusercontent.com/x"} {
		u, _ := url.Parse(raw)
		if !allowedGitHubAssetRedirect(u) {
			t.Fatal(raw)
		}
	}
	for _, raw := range []string{"http://release-assets.githubusercontent.com/x", "https://release-assets.githubusercontent.com.evil.example/x", "https://user@objects.githubusercontent.com/x", "https://127.0.0.1/x", "https://objects.githubusercontent.com:444/x"} {
		u, _ := url.Parse(raw)
		if allowedGitHubAssetRedirect(u) {
			t.Fatal(raw)
		}
	}
	r = Registry{ID: "manifest", Name: "Manifest", Provider: Manifest, Endpoint: "https://example.net/releases.json"}
	if _, e = artifactURL(r, AssetCandidate{URL: "https://other.example.net/package"}); e == nil {
		t.Fatal("cross origin asset accepted")
	}
}
