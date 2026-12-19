package software

import "testing"

func TestMetadataContracts(t *testing.T) {
	r := Registry{ID: "registry", Name: "Registry", Provider: GitHub, Repository: "owner/repo"}
	if r.Validate() != nil {
		t.Fatal("valid registry")
	}
	r.Credential = &CredentialPin{RecordID: "token", Version: 1}
	if r.Validate() != nil {
		t.Fatal("pin rejected")
	}
	for _, raw := range []string{"http://example.com/x", "https://token@example.com/x", "https://example.com/x?token=x", "https://example.com/x#key", "https://example.com/\\evil", "https:///x"} {
		bad := Registry{ID: "registry", Name: "Registry", Provider: HTTPS, Endpoint: raw}
		if bad.Validate() == nil {
			t.Fatal("unsafe endpoint accepted", raw)
		}
	}
	d := Definition{ID: "app", Name: "App", RegistryID: "registry", RegistryRevision: 1, Channel: Stable, Trust: TrustPolicy{Mode: RetainOnly}}
	if d.Validate() != nil {
		t.Fatal("valid definition")
	}
	d.Trust.Mode = SignedManifest
	if d.Validate() == nil {
		t.Fatal("missing signer accepted")
	}
	d.Trust.Key = &CredentialPin{RecordID: "key", Version: 1}
	if d.Validate() != nil {
		t.Fatal("valid signer rejected")
	}
	d.Channel = Exact
	if d.Validate() == nil {
		t.Fatal("missing exact version accepted")
	}
	d.Version = "custom-2026.12"
	if d.Validate() != nil {
		t.Fatal("valid custom version rejected")
	}
}
