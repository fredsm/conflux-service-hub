//go:build linux

package store

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestDeploymentRevisionPinsArtifact(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	now := time.Now()
	s, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	v, e := OpenVault(ctx, s, vault.NewKeyring(vault.DefaultKeyDir(path)), now)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("deployment-test")}
	if _, e = s.CompleteLogin(ctx, admin, "acquisition-test", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(dir, "software-artifacts")
	m, e := OpenAcquisitionManager(ctx, s, v, root)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if m != nil {
			m.Close()
		}
	}()
	data := []byte("test artifact")
	digest, n, e := software.ArtifactDigest(bytes.NewReader(data), 100)
	if e != nil {
		t.Fatal(e)
	}
	r := software.Registry{ID: "manual", Name: "Manual", Provider: software.Manual, Enabled: true}
	if _, e = s.PutSoftwareRegistry(ctx, a, r, 0, now); e != nil {
		t.Fatal(e)
	}
	d := software.Definition{ID: "test-app", Name: "App", RegistryID: r.ID, RegistryRevision: 1, Enabled: true, Channel: software.Exact, Version: "v1", Trust: software.TrustPolicy{Mode: software.PinnedDigest, SHA256: digest}}
	if _, e = s.PutSoftwareDefinition(ctx, a, d, 0, now); e != nil {
		t.Fatal(e)
	}
	c := software.Candidate{SourceID: "v1", Version: "v1", Assets: []software.AssetCandidate{{ID: "app", Name: "app-linux-amd64", Platform: software.Platform{OS: "linux", Arch: "amd64"}, Size: n}}}
	release, e := s.RegisterSoftwareRelease(ctx, a, d.ID, 1, c, now)
	if e != nil {
		t.Fatal(e)
	}
	req := software.AcquisitionRequest{SoftwareID: d.ID, Revision: 1, ReleaseID: release.Selected, AssetID: "app"}
	job, e := m.Start(ctx, a, req)
	if e != nil || !job.Manual {
		t.Fatal(job, e)
	}
	if _, e = m.Chunk(ctx, a, job.ID, 1, bytes.NewReader(data)); e == nil {
		t.Fatal("wrong offset accepted")
	}
	part, e := m.Chunk(ctx, a, job.ID, 0, bytes.NewReader(data[:4]))
	if e != nil || part.Received != 4 || part.State != software.Pending {
		t.Fatal(part, e)
	}
	done, e := m.Chunk(ctx, a, job.ID, 4, bytes.NewReader(data[4:]))
	if e != nil || done.State != software.Succeeded || done.Digest != digest || done.Outcome != software.OutcomeIntegrity {
		t.Fatal(done, e)
	}
	var linked, outcome string
	if e = s.db.QueryRow("SELECT digest FROM software_release_artifacts WHERE release_id=? AND asset_id='app'", release.Selected).Scan(&linked); e != nil || linked != digest {
		t.Fatal(linked, e)
	}
	if e = s.db.QueryRow("SELECT outcome FROM software_verifications WHERE id=?", job.ID).Scan(&outcome); e != nil || outcome != software.OutcomeIntegrity {
		t.Fatal(outcome, e)
	}
	p := software.Publication{ID: "app-release", Revision: 1, SoftwareID: d.ID, SoftwareRevision: 1, ReleaseID: release.Selected, AssetID: "app", VerificationID: job.ID, Digest: digest, Enabled: true}
	badPub := p
	badPub.VerificationID = digest
	if _, e = m.PutPublication(ctx, a, badPub, 0); e == nil {
		t.Fatal("unrelated verification accepted")
	}
	if _, e = m.PutPublication(ctx, a, p, 0); e != nil {
		t.Fatal(e)
	}
	target := software.InstallTarget{ID: "app-target", SoftwareID: d.ID, Platform: software.Platform{OS: "linux", Arch: "amd64"}, Adapter: software.RawBinaryAdapter, InstallerUID: 1001, AppUID: 1002, SHA256: digest}
	if _, e = s.db.ExecContext(ctx, "INSERT INTO permissions(role_id,permission) VALUES('administrator','management.software.deployment.execute') ON CONFLICT DO NOTHING"); e != nil {
		t.Fatal(e)
	}
	rev := uint64(0)
	change := DeploymentChange{TargetID: target.ID, PublicationID: p.ID, PublicationRevision: 1, ExpectedRevision: &rev}
	wrong := target
	wrong.SHA256 = job.ID
	if _, e = s.putSoftwareDeployment(ctx, a, "app", change, wrong, now); e == nil {
		t.Fatal("host digest mismatch accepted")
	}
	plan, e := s.putSoftwareDeployment(ctx, a, "app", change, target, now)
	if e != nil || plan.Revision != 1 || plan.Digest != digest {
		t.Fatal(plan, e)
	}
	if _, e = s.putSoftwareDeployment(ctx, a, "other", change, target, now); e == nil {
		t.Fatal("duplicate deployment target")
	}
	rev = 1
	plan2, e := s.putSoftwareDeployment(ctx, a, "app", change, target, now)
	if e != nil || plan2.Revision != 2 {
		t.Fatal(plan2, e)
	}
	old, e := s.SoftwareDeployment(ctx, "app", 1)
	if e != nil || old.Revision != 1 {
		t.Fatal(old, e)
	}
	p.Enabled = false
	p.Revision++
	if _, e = m.PutPublication(ctx, a, p, 1); e != nil {
		t.Fatal(e)
	}
	rev = 2
	if _, e = s.putSoftwareDeployment(ctx, a, "app", change, target, now); e == nil {
		t.Fatal("stale publication accepted")
	}
	if e = m.RetirePublication(ctx, a, p.ID, p.Revision); e != nil {
		t.Fatal(e)
	}
	if e = m.DetachArtifact(ctx, a, p.ReleaseID, p.AssetID, digest); e == nil {
		t.Fatal("deployment revision did not pin artifact")
	}
}
