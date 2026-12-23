package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/updatecontrol"
)

func planFixture(t *testing.T) (Manifest, func(Manifest) ([]byte, []byte, []byte)) {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	suffix := "-" + runtime.GOOS + "-" + runtime.GOARCH
	m := Manifest{Format: 1, Version: "v0.0.8", Channel: "stable", Schema: 26, UpdateProtocol: 1, MigrationProtocol: 1, MinimumSourceSchema: 3,
		Assets:     []Asset{{Name: "conflux-v0.0.8" + suffix + ".tar.gz", OS: runtime.GOOS, Arch: runtime.GOARCH, Size: 4, SHA256: hashBytes([]byte("core"))}},
		Updater:    &UpdaterRelease{Version: "v0.0.8", ReplacementProtocol: 1, Assets: []Asset{{Name: "conflux-updater-v0.0.8" + suffix, OS: runtime.GOOS, Arch: runtime.GOARCH, Size: 7, SHA256: hashBytes([]byte("updater"))}}},
		Supervisor: &SupervisorRelease{Version: "v0.0.8", ReplacementProtocol: 1}}
	return m, func(m Manifest) ([]byte, []byte, []byte) {
		raw, e := json.Marshal(m)
		if e != nil {
			t.Fatal(e)
		}
		return raw, ed25519.Sign(priv, raw), key
	}
}

func TestComponentPlanIndependentVersions(t *testing.T) {
	m, sign := planFixture(t)
	for _, x := range []struct {
		name, core, updater, supervisor                string
		schema                                         int
		wantCore, wantUpdater, wantManual, installable bool
	}{
		{"both", "v0.0.7", "v0.0.7", "v0.0.7", 26, true, true, true, true},
		{"core only", "v0.0.7", "v0.0.8", "v0.0.8", 26, true, false, false, true},
		{"updater only", "v0.0.8", "v0.0.7", "v0.0.8", 26, false, true, false, true},
		{"current", "v0.0.8", "v0.0.8", "v0.0.8", 26, false, false, false, false},
		{"older catalog", "v0.0.9", "v0.0.9", "v0.0.9", 26, false, false, false, false},
		{"unknown supervisor", "v0.0.7", "v0.0.8", "", 26, true, false, true, true},
		{"schema downgrade", "v0.0.7", "v0.0.7", "v0.0.7", 27, true, true, true, false},
	} {
		t.Run(x.name, func(t *testing.T) {
			raw, sig, key := sign(m)
			p, e := componentPlan(raw, sig, key, x.core, x.updater, x.supervisor, x.schema)
			if e != nil {
				t.Fatal(e)
			}
			if p.UpgradeCore != x.wantCore || p.UpgradeUpdater != x.wantUpdater || p.SupervisorManual != x.wantManual || installablePlan(p) != x.installable {
				t.Fatalf("unexpected plan: %+v", p)
			}
			p.TargetSchema++
			if installablePlan(p) {
				t.Fatal("changed approved plan accepted")
			}
		})
	}
	raw, sig, key := sign(m)
	raw[0] ^= 1
	if _, e := componentPlan(raw, sig, key, "v0.0.7", "v0.0.7", "v0.0.7", 26); e == nil {
		t.Fatal("tampered catalog accepted")
	}
	m.Channel = "development"
	raw, sig, key = sign(m)
	if _, e := componentPlan(raw, sig, key, "v0.0.7", "v0.0.7", "v0.0.7", 26); e == nil {
		t.Fatal("preview updater plan accepted")
	}
}

func TestComponentPlanRequiresNewUpdaterProtocol(t *testing.T) {
	m, sign := planFixture(t)
	m.UpdateProtocol = 2
	m.MigrationProtocol = 2
	raw, sig, key := sign(m)
	p, e := componentPlan(raw, sig, key, "v0.0.7", "v0.0.7", "v0.0.7", 26)
	if e != nil || p.CoreStatus != "requires-updater" || !installablePlan(p) {
		t.Fatalf("plan %+v %v", p, e)
	}
	if _, _, e = Verify(raw, sig, key); e == nil {
		t.Fatal("old updater accepted unsupported Core protocol")
	}
	p, e = componentPlan(raw, sig, key, "v0.0.7", "v0.0.8", "v0.0.7", 26)
	if e != nil || p.CoreStatus != "incompatible" || installablePlan(p) {
		t.Fatalf("plan %+v %v", p, e)
	}
}

func combinedFixture(t *testing.T) updatecontrol.CombinedOperation {
	m, sign := planFixture(t)
	raw, sig, key := sign(m)
	p, e := componentPlan(raw, sig, key, "v0.0.7", "v0.0.7", "v0.0.7", 26)
	if e != nil {
		t.Fatal(e)
	}
	return updatecontrol.CombinedOperation{Plan: p, Phase: "handoff", Started: 123, ReplacementStarted: 124}
}

func TestHandoffRequiresExactCommittedReplacement(t *testing.T) {
	o := combinedFixture(t)
	if !validCombined(&o) {
		t.Fatal("valid handoff rejected")
	}
	x := replacement{UpdaterReplacement: updatecontrol.UpdaterReplacement{Previous: o.Plan.UpdaterFrom, Next: o.Plan.UpdaterVersion, Phase: "starting", Started: o.ReplacementStarted}, NewSHA: o.Plan.UpdaterSHA}
	if ready, e := handoffOutcome(o, &x, o.Plan.UpdaterVersion); e != nil || ready {
		t.Fatal("candidate started but not committed")
	}
	x.Phase = "committed"
	x.Finished = x.Started + 1
	if ready, e := handoffOutcome(o, &x, o.Plan.UpdaterVersion); e != nil || !ready {
		t.Fatalf("committed: %v %v", ready, e)
	}
	if _, e := handoffOutcome(o, &x, o.Plan.UpdaterFrom); e == nil {
		t.Fatal("old running updater accepted")
	}
	x.Started++
	if _, e := handoffOutcome(o, &x, o.Plan.UpdaterVersion); e == nil {
		t.Fatal("unrelated replacement accepted")
	}
	x.Started--
	x.NewSHA = hashBytes([]byte("wrong"))
	if _, e := handoffOutcome(o, &x, o.Plan.UpdaterVersion); e == nil {
		t.Fatal("different payload accepted")
	}
	x.NewSHA = o.Plan.UpdaterSHA
	x.Phase = "rolled-back"
	if _, e := handoffOutcome(o, &x, o.Plan.UpdaterFrom); e == nil {
		t.Fatal("rollback accepted as commit")
	}
}

func TestCombinedJournalRestartAndFences(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	if e := os.Symlink("releases/v0.0.7", filepath.Join(root, "current")); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(state, "updates"), 0700); e != nil {
		t.Fatal(e)
	}
	o := combinedFixture(t)
	b := &controlBroker{root: root, state: state}
	b.status = updatecontrol.Status{Channel: "stable", Automatic: "disabled", Combined: &o, Job: updatecontrol.Job{Action: "install-plan", Phase: "handoff", Started: o.Started}}
	if e := b.saveLocked(); e != nil {
		t.Fatal(e)
	}
	if !CombinedPending(state) {
		t.Fatal("CLI mutation not fenced")
	}
	next := &controlBroker{root: root, state: state}
	if e := next.load(); e != nil {
		t.Fatal(e)
	}
	if !next.busy || next.status.Combined.Phase != "handoff" {
		t.Fatal("handoff was not resumed")
	}
	if _, code := next.request(updatecontrol.Request{Action: "check-plan"}, false); code != 409 {
		t.Fatal("competing broker plan accepted")
	}
	if _, code := next.request(updatecontrol.Request{Action: "status"}, false); code != 200 {
		t.Fatal("replacement health status blocked")
	}
	next.status.Combined.Phase = "core"
	if e := next.saveLocked(); e != nil {
		t.Fatal(e)
	}
	interrupted := &controlBroker{root: root, state: state}
	if e := interrupted.load(); e != nil {
		t.Fatal(e)
	}
	if interrupted.status.Combined.Phase != "interrupted" || interrupted.status.Job.Finished == 0 || interrupted.busy || CombinedPending(state) {
		t.Fatal("interrupted Core activation replayed or left fenced")
	}
	if e := atomicWrite(filepath.Join(state, "control.json"), []byte("invalid"), 0600); e != nil {
		t.Fatal(e)
	}
	if !CombinedPending(state) {
		t.Fatal("invalid lifecycle state accepted")
	}
}

func TestPlanDiscoveryKeepsIndependentActionsBound(t *testing.T) {
	m, sign := planFixture(t)
	for _, x := range []struct {
		name, core, updater   string
		schema, protocol      int
		wantCore, wantUpdater bool
	}{
		{"both", "v0.0.7", "v0.0.7", 26, 1, true, true},
		{"core only", "v0.0.7", "v0.0.8", 26, 1, true, false},
		{"updater only", "v0.0.8", "v0.0.7", 26, 1, false, true},
		{"requires updater", "v0.0.7", "v0.0.7", 26, 2, false, true},
		{"incompatible schema", "v0.0.7", "v0.0.7", 27, 1, false, true},
		{"current", "v0.0.8", "v0.0.8", 26, 1, false, false},
	} {
		t.Run(x.name, func(t *testing.T) {
			m.UpdateProtocol = x.protocol
			m.MigrationProtocol = x.protocol
			raw, sig, key := sign(m)
			p, e := componentPlan(raw, sig, key, x.core, x.updater, "v0.0.7", x.schema)
			if e != nil {
				t.Fatal(e)
			}
			r := planRelease{release: Release{Tag: m.Version, Body: "test notes"}, raw: raw, sig: sig, key: key}
			d, e := discoverComponents(r, p)
			if e != nil {
				t.Fatal(e)
			}
			if (d.core != nil) != x.wantCore || (d.updater != nil) != x.wantUpdater {
				t.Fatalf("unexpected independent candidates: %+v", d)
			}
			if d.core != nil && (d.core.Digest != p.ManifestDigest || d.core.Version != p.CoreVersion || d.core.Notes != "test notes") {
				t.Fatal("Core candidate not bound to plan")
			}
			if d.updater != nil && (d.updater.Digest != p.ManifestDigest || d.updater.Release != p.Release || d.updater.Version != p.UpdaterVersion) {
				t.Fatal("updater candidate not bound to plan")
			}
			r.raw = append(append([]byte(nil), raw...), ' ')
			if _, e = discoverComponents(r, p); e == nil {
				t.Fatal("changed manifest accepted for independent candidates")
			}
		})
	}
}

func TestComponentPlanCapabilityAdvertisedWithoutPlan(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	if e := os.Symlink("releases/v0.0.7", filepath.Join(root, "current")); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(state, "updates"), 0700); e != nil {
		t.Fatal(e)
	}
	b := &controlBroker{root: root, state: state}
	if e := b.load(); e != nil {
		t.Fatal(e)
	}
	status := b.snapshot()
	if status.ComponentPlanProtocol != updatecontrol.ComponentPlanProtocol || status.PlanInstallable || status.Plan != nil {
		t.Fatalf("invalid capability: %+v", status)
	}
}
