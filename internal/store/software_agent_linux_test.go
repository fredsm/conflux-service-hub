//go:build linux

package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestSoftwareAgentClaimsAndRevocation(t *testing.T) {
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
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	target.Lifecycle = &software.LifecycleTarget{ReceiptKey: base64.StdEncoding.EncodeToString(pub), HealthSeconds: 5}
	target.Lifecycle.Online = &software.OnlineTarget{ClientID: "host-one", ControlURL: "https://core.example.test"}
	scope := security.Scope{Resource: "software-target:" + target.ID, Action: "invoke"}
	makeAgent := func(id string) (storeHash []byte, credential string) {
		t.Helper()
		client, e := s.CreateClient(ctx, a, id, id, "", now)
		if e != nil {
			t.Fatal(e)
		}
		enabled := true
		if _, e = s.UpdateClient(ctx, a, client.ID, ClientUpdate{Enabled: &enabled}, now); e != nil {
			t.Fatal(e)
		}
		issued, e := s.IssueClientCredential(ctx, a, client.ID, "agent", []security.Scope{scope}, time.Hour, now)
		if e != nil {
			t.Fatal(e)
		}
		p := PolicyChange{ClientID: client.ID, Enabled: true, PolicyDefinition: security.PolicyDefinition{Name: "agent", Rules: []security.Rule{{Effect: "allow", Scope: scope, Methods: []string{"POST"}}}}}
		if _, e = s.PutPolicy(ctx, a, id+"-policy", p, now); e != nil {
			t.Fatal(e)
		}
		hash, _ := security.ClientTokenHash(issued.Token)
		return hash, issued.Credential.ID
	}
	hash, credential := makeAgent("host-one")
	other, _ := makeAgent("host-two")
	plan, e := s.putSoftwareDeployment(ctx, a, "app", change, target, now)
	if e != nil {
		t.Fatal(e)
	}
	op, e := s.beginSoftwareOperation(ctx, a, "app", "activate", plan.Revision, target, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.claimSoftwareAgent(ctx, target, other, now); e == nil {
		t.Fatal("client scope bypassed pinned identity")
	}
	claim, e := s.claimSoftwareAgent(ctx, target, hash, now)
	if e != nil || claim == nil || claim.Mode != "execute" || claim.Request.Hash() != op.Request.Hash() {
		t.Fatal(claim, e)
	}
	initialRef := plan.Ref()
	early, e := software.SignLifecycleReceipt(op.Request, "healthy", &initialRef, key)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.importAgentReceipt(ctx, target, hash, early, now); e == nil {
		t.Fatal("healthy receipt without recorded admission accepted")
	}
	admission := software.AgentAdmission{OperationID: op.Request.ID, RequestHash: op.Request.Hash()}
	if e = s.admitSoftwareAgent(ctx, target, hash, admission, now); e != nil {
		t.Fatal(e)
	}
	diagnostic, e := s.SoftwareDiagnostics(ctx, []software.InstallTarget{target}, now)
	if e != nil || len(diagnostic.Targets) != 1 || diagnostic.Targets[0].ClaimedAt == 0 || diagnostic.Targets[0].LastAdmissionAt == 0 {
		t.Fatal(diagnostic, e)
	}
	ref := plan.Ref()
	receipt, e := software.SignLifecycleReceipt(op.Request, "healthy", &ref, key)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.importAgentReceipt(ctx, target, other, receipt, now); e == nil {
		t.Fatal("wrong client receipt accepted")
	}
	if _, e = s.importAgentReceipt(ctx, target, hash, receipt, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.importAgentReceipt(ctx, target, hash, receipt, now); e != nil {
		t.Fatal("idempotency", e)
	}
	rev = 1
	next, e := s.putSoftwareDeployment(ctx, a, "app", change, target, now)
	if e != nil {
		t.Fatal(e)
	}
	op2, e := s.beginSoftwareOperation(ctx, a, "app", "activate", next.Revision, target, now)
	if e != nil {
		t.Fatal(e)
	}
	claim, e = s.claimSoftwareAgent(ctx, target, hash, now)
	if e != nil || claim.Mode != "execute" {
		t.Fatal(claim, e)
	}
	p.Enabled = false
	p.Revision++
	if _, e = m.PutPublication(ctx, a, p, 1); e != nil {
		t.Fatal(e)
	}
	admission = software.AgentAdmission{OperationID: op2.Request.ID, RequestHash: op2.Request.Hash()}
	if e = s.admitSoftwareAgent(ctx, target, hash, admission, now); e == nil {
		t.Fatal("revoked publication admitted")
	}
	claim, e = s.claimSoftwareAgent(ctx, target, hash, now)
	if e != nil || claim.Mode != "recover-only" {
		t.Fatal(claim, e)
	}
	receipt, e = software.SignLifecycleReceipt(op2.Request, "cancelled", nil, key)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.importAgentReceipt(ctx, target, hash, receipt, now); e != nil {
		t.Fatal(e)
	}
	obs, e := s.SoftwareObservation(ctx, "app")
	if e != nil || obs.Receipt.Active == nil || *obs.Receipt.Active != ref {
		t.Fatal("cancelled changed observation", obs, e)
	}
	// Create another approved revision and explicitly request cancellation.
	p.Enabled = true
	p.Revision++
	if _, e = m.PutPublication(ctx, a, p, p.Revision-1); e != nil {
		t.Fatal(e)
	}
	rev = 2
	change.PublicationRevision = p.Revision
	third, e := s.putSoftwareDeployment(ctx, a, "app", change, target, now)
	if e != nil {
		t.Fatal(e)
	}
	op3, e := s.beginSoftwareOperation(ctx, a, "app", "activate", third.Revision, target, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.requestSoftwareCancellation(ctx, a, op3.Request.ID, target, now); e != nil {
		t.Fatal(e)
	}
	claim, e = s.claimSoftwareAgent(ctx, target, hash, now)
	if e != nil || claim.Mode != "recover-only" {
		t.Fatal(claim, e)
	}
	if e = s.admitSoftwareAgent(ctx, target, hash, software.AgentAdmission{OperationID: op3.Request.ID, RequestHash: op3.Request.Hash()}, now); e == nil {
		t.Fatal("cancelled request admitted")
	}
	receipt, e = software.SignLifecycleReceipt(op3.Request, "cancelled", nil, key)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.importAgentReceipt(ctx, target, hash, receipt, now); e != nil {
		t.Fatal(e)
	}
	if e = s.RevokeClientCredential(ctx, a, "host-one", credential, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.claimSoftwareAgent(ctx, target, hash, now); e == nil {
		t.Fatal("revoked agent admitted")
	}
}
