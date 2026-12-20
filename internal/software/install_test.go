package software

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func executableFixture() []byte {
	data := make([]byte, 128)
	copy(data, "\x7fELF")
	data[4] = 2
	data[5] = 1
	data[6] = 1
	b := binary.LittleEndian
	b.PutUint16(data[16:18], 2)
	b.PutUint16(data[18:20], 62)
	b.PutUint32(data[20:24], 1)
	b.PutUint64(data[24:32], 0x1000)
	b.PutUint64(data[32:40], 64)
	b.PutUint16(data[52:54], 64)
	b.PutUint16(data[54:56], 56)
	b.PutUint16(data[56:58], 1)
	ph := data[64:120]
	b.PutUint32(ph[:4], 1)
	b.PutUint32(ph[4:8], 5)
	b.PutUint64(ph[8:16], 120)
	b.PutUint64(ph[16:24], 0x1000)
	b.PutUint64(ph[32:40], 8)
	b.PutUint64(ph[40:48], 8)
	return data
}
func testInstallPlan(t *testing.T) (InstallTarget, InstallPlan, []byte) {
	t.Helper()
	data := executableFixture()
	digest, n, e := ArtifactDigest(bytes.NewReader(data), 1000)
	if e != nil {
		t.Fatal(e)
	}
	target := InstallTarget{ID: "app-one", SoftwareID: "sample", Platform: Platform{"linux", "amd64"}, Adapter: RawBinaryAdapter, InstallerUID: 1001, AppUID: 1002, SHA256: digest}
	p := InstallPlan{DeploymentID: "sample-production", Revision: 1, TargetID: target.ID, TargetFingerprint: target.Fingerprint(), PublicationID: "sample-release", PublicationRevision: 1, SoftwareID: target.SoftwareID, SoftwareRevision: 1, ReleaseID: strings.Repeat("a", 64), VerificationID: strings.Repeat("b", 64), AssetID: "binary", Version: "v1", Platform: target.Platform, Digest: digest, Size: n}
	return target, p, data
}
func TestInstallPlanTrust(t *testing.T) {
	target, p, data := testInstallPlan(t)
	if e := p.CheckTarget(target); e != nil {
		t.Fatal(e)
	}
	if e := ValidateExecutable(bytes.NewReader(data), p.Size, p.Platform); e != nil {
		t.Fatal(e)
	}
	if e := ValidateExecutable(bytes.NewReader(data), p.Size, Platform{"linux", "arm64"}); e == nil {
		t.Fatal("wrong arch")
	}
	if e := ValidateExecutable(strings.NewReader("#!/bin/sh"), 9, p.Platform); e == nil {
		t.Fatal("script accepted")
	}
	bad := p
	bad.Digest = strings.Repeat("c", 64)
	if bad.CheckTarget(target) == nil {
		t.Fatal("wrong digest")
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	target.SHA256 = ""
	target.PublicKey = base64.StdEncoding.EncodeToString(pub)
	p.TargetFingerprint = target.Fingerprint()
	raw, _ := json.Marshal(SignedArtifactManifest{1, p.SoftwareID, p.Version, p.AssetID, p.Platform, p.Size, p.Digest})
	p.Proof = &Proof{Manifest: raw, Signature: ed25519.Sign(key, raw)}
	if e = p.CheckTarget(target); e != nil {
		t.Fatal(e)
	}
	bad = p
	bad.Version = "v2"
	if bad.CheckTarget(target) == nil {
		t.Fatal("signature replayed across versions")
	}
	bad = p
	bad.TargetFingerprint = strings.Repeat("d", 64)
	if bad.CheckTarget(target) == nil {
		t.Fatal("stale target")
	}
	other := target
	other.ID = "other"
	if ValidateTargets([]InstallTarget{target, other}) == nil {
		t.Fatal("shared UID accepted")
	}
	if ReadInstallJSON(strings.NewReader("{\"unknown\":true}"), new(InstallPlan)) == nil {
		t.Fatal("unknown fields accepted")
	}
}
