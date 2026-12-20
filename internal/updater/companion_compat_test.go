package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"runtime"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/schema"
)

// The existing updater contract deliberately ignores the separately signed
// companion catalog. Only the existing matching Core asset is selected.
func TestSoftwareCompanionManifestCompatibility(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	core := []byte("core package")
	digest := sha256.Sum256(core)
	asset := Asset{Name: fmt.Sprintf("conflux-v1.2.3-%s-%s.tar.gz", runtime.GOOS, runtime.GOARCH), OS: runtime.GOOS, Arch: runtime.GOARCH, Size: int64(len(core)), SHA256: hex.EncodeToString(digest[:])}
	manifest := map[string]any{
		"format": 1, "version": "v1.2.3", "database_schema": 17,
		"assets": []Asset{asset}, "software_tools": []Asset{{Name: "companion.tar.gz", OS: runtime.GOOS, Arch: runtime.GOARCH, Size: 123, SHA256: asset.SHA256}},
	}
	if !schema.Supported(17) {
		t.Fatal("Stage 10 schema not supported")
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, raw)
	_, selected, err := Verify(raw, sig, key)
	if err != nil || selected != asset || CheckPackage(selected, core) != nil {
		t.Fatalf("companion affected Core selection: %v, %+v", err, selected)
	}
	manifest["software_tools"] = []Asset{}
	raw, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = Verify(raw, sig, key); err == nil {
		t.Fatal("altered signed companion metadata accepted")
	}
}
