package updater

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/updatecontrol"
)

const combinedTimeout = 10 * time.Minute

// PlanID binds the signed catalog and the observed local identities. It is
// not an authorization token; the management endpoint authorizes the human.
func planID(p updatecontrol.ComponentPlan) string {
	p.ID = ""
	raw, _ := json.Marshal(p)
	return hashBytes(raw)
}

func componentPlan(raw, sig, key []byte, core, updater, supervisor string, schema int) (updatecontrol.ComponentPlan, error) {
	var p updatecontrol.ComponentPlan
	m, e := signedManifest(raw, sig, key)
	if e != nil {
		return p, e
	}
	if !stableVersion(m.Version) || (m.Channel != "" && m.Channel != "stable") || !stableVersion(core) || !stableVersion(updater) || !validSchema(schema) {
		return p, errors.New("invalid stable component catalog or installed identity")
	}
	if _, e = coreCatalog(m); e != nil {
		return p, e
	}
	p = updatecontrol.ComponentPlan{Release: m.Version, ManifestDigest: hashBytes(raw), CoreFrom: core, CoreVersion: m.Version, SourceSchema: schema, TargetSchema: m.Schema, UpdaterFrom: updater, SupervisorFrom: supervisor, CoreStatus: "current"}
	if m.Updater != nil {
		_, a, e := VerifyUpdater(raw, sig, key)
		if e != nil {
			return p, e
		}
		p.UpdaterVersion = m.Updater.Version
		p.UpdaterSHA = a.SHA256
		p.UpgradeUpdater = checkUpgrade(updater, p.UpdaterVersion) == nil
	}
	if m.Supervisor != nil {
		if !stableVersion(m.Supervisor.Version) || m.Supervisor.ReplacementProtocol <= 0 {
			return p, errors.New("invalid supervisor catalog")
		}
		p.SupervisorVersion = m.Supervisor.Version
		p.SupervisorManual = supervisor == "" || checkUpgrade(supervisor, p.SupervisorVersion) == nil || m.Supervisor.ReplacementProtocol != ReplacementProtocol
	}
	if checkUpgrade(core, m.Version) == nil {
		p.UpgradeCore = true
		switch {
		case compatible(m, schema) == nil:
			p.CoreStatus = "ready"
			if schema != m.Schema {
				p.CoreStatus = "migration-required"
			}
		case !validProtocols(m) && p.UpgradeUpdater && m.UpdateProtocol > 0 && m.MigrationProtocol > 0 && validSchema(m.MinimumSourceSchema) && schema >= m.MinimumSourceSchema && schema <= m.Schema:
			// The replacement must independently accept the exact signed Core
			// catalog and actual schema before activation. No protocol bypass.
			p.CoreStatus = "requires-updater"
		default:
			p.CoreStatus = "incompatible"
		}
	} else if checkUpgrade(m.Version, core) == nil {
		p.CoreStatus = "older"
	}
	p.ID = planID(p)
	return p, nil
}

func installablePlan(p updatecontrol.ComponentPlan) bool {
	if p.ID != planID(p) || !validDigest(p.ManifestDigest) || !stableVersion(p.Release) || p.CoreVersion != p.Release || !stableVersion(p.CoreFrom) || !stableVersion(p.UpdaterFrom) || !validSchema(p.SourceSchema) || !validSchema(p.TargetSchema) {
		return false
	}
	if !p.UpgradeCore && !p.UpgradeUpdater {
		return false
	}
	if p.UpgradeCore {
		if checkUpgrade(p.CoreFrom, p.CoreVersion) != nil || p.SourceSchema > p.TargetSchema {
			return false
		}
		if p.CoreStatus != "ready" && p.CoreStatus != "migration-required" && (p.CoreStatus != "requires-updater" || !p.UpgradeUpdater) {
			return false
		}
	}
	if p.UpgradeUpdater && (!validDigest(p.UpdaterSHA) || checkUpgrade(p.UpdaterFrom, p.UpdaterVersion) != nil) {
		return false
	}
	return true
}

func (b *controlBroker) supervisorIdentity() string {
	raw, e := privateLocalFile(filepath.Join(b.root, "updater", ".local-supervisor-version"))
	if e != nil {
		return ""
	}
	v := strings.TrimSpace(string(raw))
	if !stableVersion(v) {
		return ""
	}
	return v
}

type planRelease struct {
	release       Release
	raw, sig, key []byte
}

func (b *controlBroker) fetchPlanRelease(ctx context.Context, tag string) (planRelease, error) {
	var p planRelease
	var e error
	p.key, e = b.publicKey()
	if e != nil {
		return p, e
	}
	if tag == "" {
		p.release, e = b.github.Latest(ctx)
	} else {
		p.release, e = b.github.ByTag(ctx, tag)
	}
	if e != nil {
		return p, e
	}
	if p.release.Draft || p.release.Prerelease || !stableVersion(p.release.Tag) || (tag != "" && p.release.Tag != tag) {
		return p, errors.New("stable release required")
	}
	p.raw, e = b.github.Download(ctx, p.release, "manifest.json", 1<<20)
	if e != nil {
		return p, e
	}
	p.sig, e = b.github.Download(ctx, p.release, "manifest.sig", 64)
	if e != nil {
		return p, e
	}
	m, e := signedManifest(p.raw, p.sig, p.key)
	if e != nil {
		return p, e
	}
	if m.Version != p.release.Tag || m.Format != 1 || (m.Channel != "" && m.Channel != "stable") {
		return p, errors.New("signed stable release mismatch")
	}
	return p, nil
}

func (b *controlBroker) planFor(ctx context.Context, r planRelease) (updatecontrol.ComponentPlan, error) {
	var p updatecontrol.ComponentPlan
	core, e := currentVersion(b.root)
	if e != nil {
		return p, e
	}
	schema, e := b.currentSchema(ctx)
	if e != nil {
		return p, e
	}
	return componentPlan(r.raw, r.sig, r.key, core, BuildVersion, b.supervisorIdentity(), schema)
}

// Discovery supplies the existing explicit Core-only and Updater-only
// actions from the very same manifest as the recommended plan. A Core that
// requires a new updater protocol is not eligible for the independent action.
type planDiscovery struct {
	plan    updatecontrol.ComponentPlan
	core    *updatecontrol.Candidate
	updater *updatecontrol.UpdaterCandidate
}

func discoverComponents(r planRelease, p updatecontrol.ComponentPlan) (planDiscovery, error) {
	d := planDiscovery{plan: p}
	if p.ManifestDigest != hashBytes(r.raw) {
		return d, errors.New("component discovery manifest changed")
	}
	if p.UpgradeCore && (p.CoreStatus == "ready" || p.CoreStatus == "migration-required") {
		m, _, e := Verify(r.raw, r.sig, r.key)
		if e != nil {
			return d, e
		}
		if m.Version != p.CoreVersion || m.Schema != p.TargetSchema || compatible(m, p.SourceSchema) != nil {
			return d, errors.New("Core discovery disagrees with plan")
		}
		notes := r.release.Body
		if len(notes) > 8192 {
			notes = notes[:8192]
		}
		compatibility := "same-schema"
		if p.CoreStatus == "migration-required" {
			compatibility = "migration-required"
		}
		d.core = &updatecontrol.Candidate{Version: m.Version, Schema: m.Schema, Channel: "stable", Digest: p.ManifestDigest, Notes: notes, MigrationProtocol: m.MigrationProtocol, MinimumSourceSchema: m.MinimumSourceSchema, Compatibility: compatibility}
	}
	if p.UpgradeUpdater {
		m, a, e := VerifyUpdater(r.raw, r.sig, r.key)
		if e != nil {
			return d, e
		}
		if m.Updater.Version != p.UpdaterVersion || a.SHA256 != p.UpdaterSHA {
			return d, errors.New("updater discovery disagrees with plan")
		}
		d.updater = &updatecontrol.UpdaterCandidate{Version: p.UpdaterVersion, Release: p.Release, Digest: p.ManifestDigest}
	}
	return d, nil
}

func (b *controlBroker) checkPlan(ctx context.Context) (planDiscovery, error) {
	r, e := b.fetchPlanRelease(ctx, "")
	if e != nil {
		return planDiscovery{}, e
	}
	p, e := b.planFor(ctx, r)
	if e != nil {
		return planDiscovery{}, e
	}
	return discoverComponents(r, p)
}

// Ordinary root CLI mutators must not race the durable handoff. Read-only
// probes remain available, including the supervisor's candidate health check.
func CombinedPending(state string) bool {
	raw, e := readBounded(filepath.Join(state, "control.json"), 1<<20)
	if os.IsNotExist(e) {
		return false
	}
	if e != nil {
		return true
	}
	var s updatecontrol.Status
	if json.Unmarshal(raw, &s) != nil {
		return true
	}
	return s.Combined != nil && s.Combined.Finished == 0
}

func validCombined(o *updatecontrol.CombinedOperation) bool {
	if o == nil || o.Finished != 0 || o.Started <= 0 || !installablePlan(o.Plan) {
		return false
	}
	switch o.Phase {
	case "preparing":
		return o.ReplacementStarted == 0
	case "handoff":
		return o.Plan.UpgradeUpdater && o.ReplacementStarted >= o.Started
	case "core":
		return o.Plan.UpgradeCore && ((!o.Plan.UpgradeUpdater && o.ReplacementStarted == 0) || (o.Plan.UpgradeUpdater && o.ReplacementStarted >= o.Started))
	}
	return false
}

// Only an exact, terminal supervisor journal can authorize continuation.
// queued/starting are not success; the new broker must allow readiness probes
// before the supervisor commits, then wait for that durable commit.
func handoffOutcome(o updatecontrol.CombinedOperation, t *replacement, running string) (bool, error) {
	if !validCombined(&o) || !o.Plan.UpgradeUpdater || (o.Phase != "handoff" && o.Phase != "core") || t == nil || t.Started != o.ReplacementStarted || t.Previous != o.Plan.UpdaterFrom || t.Next != o.Plan.UpdaterVersion || t.NewSHA != o.Plan.UpdaterSHA {
		return false, errors.New("replacement journal does not match approved plan")
	}
	if t.Phase == "committed" {
		if running != o.Plan.UpdaterVersion || t.Finished < t.Started {
			return false, errors.New("replacement identity or completion mismatch")
		}
		return true, nil
	}
	if t.Phase == "rolled-back" || t.Phase == "failed" || t.Phase == "manual-recovery" {
		return false, errors.New("updater replacement did not commit")
	}
	return false, nil
}

func (b *controlBroker) combinedPhase(phase string, replacementStarted int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.status.Combined == nil {
		return errors.New("combined operation missing")
	}
	old := b.status
	next := *b.status.Combined
	next.Phase = phase
	if replacementStarted != 0 {
		next.ReplacementStarted = replacementStarted
	}
	if !validCombined(&next) {
		return errors.New("invalid combined transition")
	}
	b.status.Combined = &next
	b.status.Job.Phase = phase
	if e := b.saveLocked(); e != nil {
		b.status = old
		b.busy = true
		return e
	}
	return nil
}

func (b *controlBroker) finishCombined(e error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	old := b.status
	if b.status.Combined == nil {
		return errors.New("combined operation missing")
	}
	next := *b.status.Combined
	o := &next
	b.status.Combined = o
	o.Finished = time.Now().Unix()
	b.status.Job.Finished = o.Finished
	if e != nil {
		log.Printf("combined update failed: %v", e)
		o.Phase = "failed"
		o.Error = "Combined update stopped; inspect component and Core transaction history."
		b.status.Job.Phase = o.Phase
		b.status.Job.Error = o.Error
		b.status.Automatic = "disabled"
		b.status.NextCheck = 0
	} else {
		o.Phase = "completed"
		b.status.Job.Phase = o.Phase
	}
	b.status.Candidate = nil
	b.status.Staged = ""
	b.status.UpdaterCandidate = nil
	b.status.Plan = nil
	if se := b.saveLocked(); se != nil {
		// Keep mutations blocked in this process if the terminal state is not durable.
		log.Printf("cannot persist combined update outcome: %v", se)
		b.status = old
		b.busy = true
		return se
	}
	b.busy = false
	return nil
}

func (b *controlBroker) performCombined(o updatecontrol.CombinedOperation) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	time.Sleep(750 * time.Millisecond)
	p := o.Plan
	r, e := b.fetchPlanRelease(ctx, p.Release)
	if e == nil {
		var fresh updatecontrol.ComponentPlan
		fresh, e = b.planFor(ctx, r)
		if e == nil && fresh.ID != p.ID {
			e = errors.New("approved component plan changed; check again")
		}
	}
	if e != nil {
		b.finishCombined(e)
		return
	}
	if LocalInstallPending(b.root) {
		b.finishCombined(errors.New("local installation pending"))
		return
	}
	if !p.UpgradeUpdater {
		b.finishCombined(b.applyCombinedCore(ctx, p))
		return
	}
	_, a, e := VerifyUpdater(r.raw, r.sig, r.key)
	if e == nil {
		var data []byte
		data, e = b.github.Download(ctx, r.release, a.Name, a.Size)
		if e == nil {
			e = QueueUpdater(b.root, b.state, r.raw, r.sig, r.key, data)
		}
	}
	if e != nil {
		b.finishCombined(e)
		return
	}
	t, e := readReplacement(b.state)
	if e == nil && (t == nil || t.Phase != "queued" || t.Previous != p.UpdaterFrom || t.Next != p.UpdaterVersion || t.NewSHA != p.UpdaterSHA || t.Started < o.Started) {
		e = errors.New("queued replacement does not match plan")
	}
	if e != nil {
		b.finishCombined(e)
		return
	}
	// Persist exact handoff before allowing systemd to stop the broker.
	if e = b.combinedPhase("handoff", t.Started); e != nil {
		b.finishCombined(e)
		return
	}
	o.Phase = "handoff"
	o.ReplacementStarted = t.Started
	if e = DispatchUpdater(ctx); e != nil {
		b.finishCombined(e)
		return
	}
	// If replacement fails before stopping this broker, observe the terminal
	// failure here. On success systemd stops this process and the new one resumes.
	b.resumeCombined(o)
}

func (b *controlBroker) resumeCombined(o updatecontrol.CombinedOperation) {
	// Deadline is anchored to the persisted handoff, not reset by reboot.
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(o.ReplacementStarted, 0).Add(combinedTimeout))
	defer cancel()
	for {
		if ctx.Err() != nil {
			b.finishCombined(errors.New("updater handoff timed out"))
			return
		}
		t, e := readReplacement(b.state)
		if e != nil {
			b.finishCombined(e)
			return
		}
		ok, e := handoffOutcome(o, t, BuildVersion)
		if e != nil {
			b.finishCombined(e)
			return
		}
		if ok {
			// The supervisor may still hold the common update lock just after its
			// committed journal becomes visible. Wait for release before staging Core.
			lock, le := lockUpdates(b.root)
			if le == nil {
				// Re-read under the shared lock: a visible commit alone is not
				// proof that the protected replacement still matches approval.
				latest, ve := readReplacement(b.state)
				if ve == nil {
					var committed bool
					committed, ve = handoffOutcome(o, latest, BuildVersion)
					if ve == nil && !committed {
						ve = errors.New("replacement commit changed")
					}
				}
				if ve == nil {
					ve = b.verifyHandoff(o.Plan)
				}
				unlockUpdates(lock)
				if ve != nil {
					b.finishCombined(ve)
					return
				}
				break
			}
		}
		select {
		case <-ctx.Done():
			b.finishCombined(ctx.Err())
			return
		case <-time.After(time.Second):
		}
	}
	cancel()
	// Revalidate the retained manifest identity in the new updater before
	// either marking success or delegating Core. Never follow a newer latest tag.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel2()
	if LocalInstallPending(b.root) {
		b.finishCombined(errors.New("local installation pending"))
		return
	}
	if e := replacementPending(b.state); e != nil {
		b.finishCombined(e)
		return
	}
	b.finishCombined(b.applyCombinedCore(ctx2, o.Plan))
}

// The retained, signed catalog and installed executable must still be the
// exact approved artifact, not merely another binary reporting the same version.
func verifyHandoffCatalog(p updatecontrol.ComponentPlan, raw, sig, key []byte) error {
	if hashBytes(raw) != p.ManifestDigest {
		return errors.New("retained replacement catalog changed")
	}
	m, a, e := VerifyUpdater(raw, sig, key)
	if e != nil || m.Version != p.Release || m.Updater.Version != p.UpdaterVersion || a.SHA256 != p.UpdaterSHA {
		return errors.New("retained replacement catalog is not approved")
	}
	return nil
}

func (b *controlBroker) verifyHandoff(p updatecontrol.ComponentPlan) error {
	key, e := b.publicKey()
	if e != nil {
		return e
	}
	raw, e := readBounded(filepath.Join(replacementDir(b.state), "manifest.json"), 1<<20)
	if e != nil {
		return e
	}
	sig, e := readBounded(filepath.Join(replacementDir(b.state), "manifest.sig"), 64)
	if e != nil {
		return e
	}
	if e = verifyHandoffCatalog(p, raw, sig, key); e != nil {
		return e
	}
	_, e = checkFileDigest(updaterPath(b.root), p.UpdaterSHA)
	return e
}

// Core activation always goes through the established stage/migration/
// transaction path. Only the originally authorized source and target may be
// used. Re-fetch by tag and verify the original manifest digest.
func (b *controlBroker) applyCombinedCore(ctx context.Context, p updatecontrol.ComponentPlan) error {
	current, e := currentVersion(b.root)
	if e != nil {
		return e
	}
	if current != p.CoreFrom {
		return errors.New("Core source changed during plan")
	}
	source, e := b.currentSchema(ctx)
	if e != nil || source != p.SourceSchema {
		return errors.New("database schema changed during plan")
	}
	wantUpdater := p.UpdaterFrom
	if p.UpgradeUpdater {
		wantUpdater = p.UpdaterVersion
	}
	if BuildVersion != wantUpdater || b.supervisorIdentity() != p.SupervisorFrom || LocalInstallPending(b.root) {
		return errors.New("installed updater or lifecycle changed")
	}
	r, e := b.fetchPlanRelease(ctx, p.Release)
	if e != nil {
		return e
	}
	if hashBytes(r.raw) != p.ManifestDigest {
		return errors.New("signed release changed; check again")
	}
	if p.UpgradeUpdater {
		m, a, e := VerifyUpdater(r.raw, r.sig, r.key)
		if e != nil || m.Updater.Version != p.UpdaterVersion || a.SHA256 != p.UpdaterSHA {
			return errors.New("signed updater catalog changed")
		}
	}
	if !p.UpgradeCore {
		return nil
	}
	m, _, e := Verify(r.raw, r.sig, r.key)
	if e != nil {
		return e
	}
	if m.Version != p.CoreVersion || m.Schema != p.TargetSchema {
		return errors.New("Core catalog changed")
	}
	if e = compatible(m, source); e != nil {
		return e
	}
	if e = b.combinedPhase("core", 0); e != nil {
		return e
	}
	return b.applyWithPlan(ctx, updatecontrol.Candidate{Version: p.CoreVersion, Schema: p.TargetSchema, Channel: "stable", Digest: p.ManifestDigest}, true, p.ID)
}
