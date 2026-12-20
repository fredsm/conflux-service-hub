//go:build linux

package store

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestManualAcquisitionAndRecovery(t *testing.T) {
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
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("acquisition-test")}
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
	c := software.Candidate{SourceID: "v1", Version: "v1", Assets: []software.AssetCandidate{{ID: "app", Name: "app-linux-amd64", Size: n}}}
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
	download, e := m.OpenDownload(ctx, p.ID, func() error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	got, e := io.ReadAll(download)
	if e != nil || !bytes.Equal(got, data) {
		download.Close()
		t.Fatal(string(got), e)
	}
	if e = m.DetachArtifact(ctx, a, p.ReleaseID, p.AssetID, digest); e == nil {
		download.Close()
		t.Fatal("published artifact detached")
	}
	p.Enabled = false
	p.Revision++
	if _, e = m.PutPublication(ctx, a, p, 1); e != nil {
		download.Close()
		t.Fatal(e)
	}
	if e = download.Guard(); e == nil {
		download.Close()
		t.Fatal("active reader ignored disable")
	}
	download.Close()
	if unexpected, err := m.OpenDownload(ctx, p.ID, func() error { return nil }); err == nil {
		unexpected.Close()
		t.Fatal("disabled publication served")
	}
	if e = m.DetachArtifact(ctx, a, p.ReleaseID, p.AssetID, digest); e == nil {
		t.Fatal("disabled publication did not pin")
	}
	if e = m.RetirePublication(ctx, a, p.ID, p.Revision); e != nil {
		t.Fatal(e)
	}
	p.Revision = 1
	p.Enabled = true
	if _, e = m.PutPublication(ctx, a, p, 0); e == nil {
		t.Fatal("retired ID reused")
	}
	if e = m.DetachArtifact(ctx, a, p.ReleaseID, p.AssetID, digest); e != nil {
		t.Fatal(e)
	}
	// New observation with the same approved digest but another asset ID;
	// a completed mismatching body is quarantined, never linked.
	c.SourceID = "changed"
	c.Assets[0].ID = "other"
	rel, e := s.RegisterSoftwareRelease(ctx, a, d.ID, 1, c, now)
	if e != nil {
		t.Fatal(e)
	}
	req.ReleaseID = rel.Selected
	req.AssetID = "other"
	j, e := m.Start(ctx, a, req)
	if e != nil {
		t.Fatal(e)
	}
	bad := bytes.Repeat([]byte("x"), len(data))
	done, e = m.Chunk(ctx, a, j.ID, 0, bytes.NewReader(bad))
	if e != nil || done.State != software.Failed || done.Outcome != software.OutcomeQuarantined {
		t.Fatal(done, e)
	}
	var count int
	if e = s.db.QueryRow("SELECT count(*) FROM software_release_artifacts WHERE release_id=? AND digest IS NULL", rel.Selected).Scan(&count); e != nil || count != 1 {
		t.Fatal(count, e)
	}
	// Both detached and quarantined blobs are eligible after their minimum age.
	if _, e = s.db.ExecContext(ctx, "UPDATE software_artifacts SET created_at=?", now.Add(-8*24*time.Hour).Unix()); e != nil {
		t.Fatal(e)
	}
	policy, candidates, e := s.RetentionPreview(ctx, now)
	if e != nil || len(candidates) != 2 {
		t.Fatal(policy, candidates, e)
	}
	if e = m.PruneArtifacts(ctx, a, policy.Revision, []string{digest}); e != nil {
		t.Fatal(e)
	}
	if unexpected, err := m.repo.OpenObject(ctx, digest, n); err == nil {
		unexpected.Close()
		t.Fatal("pruned bytes remain")
	}
	c.SourceID = "interrupted"
	c.Assets[0].ID = "third"
	rel, e = s.RegisterSoftwareRelease(ctx, a, d.ID, 1, c, now)
	if e != nil {
		t.Fatal(e)
	}
	req.ReleaseID = rel.Selected
	req.AssetID = "third"
	j, e = m.Start(ctx, a, req)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Chunk(ctx, a, j.ID, 0, bytes.NewReader(data[:4])); e != nil {
		t.Fatal(e)
	}
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	m, e = OpenAcquisitionManager(ctx, s, v, root)
	if e != nil {
		t.Fatal(e)
	}
	recovered, e := s.AcquisitionJob(ctx, j.ID)
	if e != nil || recovered.State != software.Failed {
		t.Fatal(recovered, e)
	}
}
