package software

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

type fakeLifecycle struct {
	journal      LifecycleJournal
	selected     *InstallPlan
	failRevision uint64
	failAll      bool
	savedPending bool
	stops        int
}

func (f *fakeLifecycle) Prepare(context.Context, InstallPlan) error { return nil }
func (f *fakeLifecycle) Stop(context.Context) error {
	f.stops++
	if !f.savedPending {
		return errors.New("not journaled")
	}
	return nil
}
func (f *fakeLifecycle) Select(p *InstallPlan) error { f.selected = p; return nil }
func (f *fakeLifecycle) StartHealthy(_ context.Context, p InstallPlan) error {
	if f.failAll || p.Revision == f.failRevision {
		return ErrProvider
	}
	return nil
}
func (f *fakeLifecycle) Guard() error { return nil }
func (f *fakeLifecycle) Save(j LifecycleJournal) error {
	f.journal = j
	if j.Pending != nil {
		f.savedPending = true
	}
	return nil
}
func lifecycleFixture(t *testing.T) (InstallTarget, InstallPlan, InstallPlan, ed25519.PrivateKey) {
	t.Helper()
	target, p, _ := testInstallPlan(t)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	target.Lifecycle = &LifecycleTarget{ReceiptKey: base64.StdEncoding.EncodeToString(pub), HealthSeconds: 5}
	p.TargetFingerprint = target.Fingerprint()
	next := p
	next.Revision++
	return target, p, next, key
}
func TestLifecycleActivationRollbackAndRecovery(t *testing.T) {
	target, p, next, key := lifecycleFixture(t)
	req := LifecycleRequest{ID: strings.Repeat("a", 64), Sequence: 1, Kind: "activate", TargetFingerprint: target.Fingerprint(), Plan: p}
	b := &fakeLifecycle{}
	r, e := runLifecycle(context.Background(), b, LifecycleJournal{}, req, target, key)
	if e != nil || r.Status != "healthy" || r.Verify(req, target) != nil || !samePlan(b.journal.Active, &p) {
		t.Fatal(r, e)
	}
	again, e := runLifecycle(context.Background(), b, b.journal, req, target, key)
	if e != nil || again.RequestHash != r.RequestHash || b.stops != 1 {
		t.Fatal(again, e, b.stops)
	}
	req2 := LifecycleRequest{ID: strings.Repeat("b", 64), Sequence: 2, Kind: "activate", TargetFingerprint: target.Fingerprint(), Plan: next, Previous: &p}
	b.failRevision = next.Revision
	r, e = runLifecycle(context.Background(), b, b.journal, req2, target, key)
	if e != nil || r.Status != "rolled-back" || r.Verify(req2, target) != nil || !samePlan(b.journal.Active, &p) {
		t.Fatal(r, e)
	}
	req3 := req2
	req3.ID = strings.Repeat("c", 64)
	req3.Sequence = 3
	b.failAll = true
	r, e = runLifecycle(context.Background(), b, b.journal, req3, target, key)
	if e != nil || r.Status != "recovery-required" || b.journal.Pending == nil || r.Active != nil {
		t.Fatal(r, e)
	}
	b.failAll = false
	other := req3
	other.ID = strings.Repeat("d", 64)
	if _, e = runLifecycle(context.Background(), b, b.journal, other, target, key); e == nil {
		t.Fatal("different recovery request accepted")
	}
	r, e = runLifecycle(context.Background(), b, b.journal, req3, target, key)
	if e != nil || r.Status != "rolled-back" || b.journal.Pending != nil {
		t.Fatal(r, e)
	}
	r.Signature[0] ^= 1
	if r.Verify(req3, target) == nil {
		t.Fatal("forged receipt accepted")
	}
}
func TestLifecycleFirstFailureAndHistoricalPin(t *testing.T) {
	target, p, next, key := lifecycleFixture(t)
	req := LifecycleRequest{ID: strings.Repeat("f", 64), Sequence: 1, Kind: "activate", TargetFingerprint: target.Fingerprint(), Plan: p}
	b := &fakeLifecycle{failAll: true}
	r, e := runLifecycle(context.Background(), b, LifecycleJournal{}, req, target, key)
	if e != nil || r.Status != "failed" || r.Active != nil || b.selected != nil {
		t.Fatal(r, e)
	}
	oldDigest := p.Digest
	target.SHA256 = strings.Repeat("e", 64)
	next.Digest = target.SHA256
	next.TargetFingerprint = target.Fingerprint()
	if p.CheckHistoricalTarget(target) == nil {
		t.Fatal("old digest no longer approved")
	}
	target.Lifecycle.RollbackSHA256 = oldDigest
	next.TargetFingerprint = target.Fingerprint()
	if p.CheckHistoricalTarget(target) != nil || next.CheckTarget(target) != nil {
		t.Fatal("host-approved rollback pin rejected")
	}
}
