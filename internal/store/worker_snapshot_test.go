package store

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/vault"
	"github.com/fredsm/conflux-service-hub/internal/workeripc"
)

func TestWorkerSnapshotScopeAndRevision(t *testing.T) {
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	path := filepath.Join(t.TempDir(), "db")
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
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("session")}
	if _, e = s.CompleteLogin(ctx, admin, "session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	g := flux.WorkerGroup{ID: "api", Name: "API", Enabled: true, MaxFluxes: 4, MemoryBytes: 128 << 20, CPUQuotaPercent: 200}
	if _, e = s.PutWorkerGroup(ctx, a, g, 0, now); e != nil {
		t.Fatal(e)
	}
	put := func(id string, rev int64) {
		t.Helper()
		d := connectivity.Definition{ID: id, Name: id, Kind: connectivity.UpstreamKind, Configuration: connectivity.Configuration{Upstream: &connectivity.Upstream{Origin: "https://192.168.77.1:8443", AllowedCIDRs: []string{"192.168.77.0/24"}}}}
		if _, e := v.PutConnectivity(ctx, a, d, rev, now); e != nil {
			t.Fatal(e)
		}
	}
	put("origin", 0)
	put("other", 0)
	rec, e := v.Create(ctx, a, VaultCreate{ID: "token", Name: "Token", Type: "api-token", Value: json.RawMessage(`"never-exported-secret"`)}, now)
	if e != nil {
		t.Fatal(e)
	}
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "relay", Name: "Relay", Type: flux.APIRelayType, Runtime: flux.SharedWorker, WorkerGroup: g.ID, WorkerGroupRevision: 1, Enabled: true, ResourceRefs: []string{"origin"}, SecretRefs: []string{"vault://token"}, Settings: json.RawMessage(`{"upstream_id":"origin","methods":["GET"],"upstream_path":"/api","auth_mode":"bearer","auth_ref":"vault://token"}`)}
	if e = v.SetGrant(ctx, a, rec.ID, d.ID, true, now); e != nil {
		t.Fatal(e)
	}
	p := workeripc.Plan{WorkerID: "worker-a", Mode: string(flux.SharedWorker), GroupID: g.ID, GroupRevision: 1, Assignments: []workeripc.Assignment{{FluxID: d.ID, Revision: 1}}}
	if _, e = s.SaveManagedDraft(ctx, a, d, 0, "", now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.workerSnapshot(ctx, p, now); e == nil {
		t.Fatal("draft registered")
	}
	// Test fixture only: the staged production write path still rejects worker desired placement.
	if _, e = s.SaveFlux(ctx, d, 0); e == nil {
		t.Fatal("worker activated")
	}
	body, e := json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec("INSERT INTO fluxes(id,revision,definition) VALUES(?,1,?)", d.ID, body); e != nil {
		t.Fatal(e)
	}
	snap, e := s.workerSnapshot(ctx, p, now)
	if e != nil || snap.Validate(p) != nil {
		t.Fatal(snap, e)
	}
	if snap.Limits.MemoryBytes != 128<<20 || len(snap.Fluxes[0].Pins) != 2 {
		t.Fatal(snap)
	}
	pins := snap.Fluxes[0].Pins
	if pins[0] != (workeripc.Pin{Kind: "resource", ID: "origin", Revision: 1}) || pins[1].Kind != "vault-reference" || pins[1].ID != "token" || pins[1].Version != 1 {
		t.Fatal(pins)
	}
	wire, e := json.Marshal(snap)
	if e != nil || bytes.Contains(wire, []byte("never-exported-secret")) || bytes.Contains(wire, []byte(`"other"`)) {
		t.Fatal("snapshot leakage", e)
	}
	stale := p.Clone()
	stale.Assignments[0].Revision++
	if _, e = s.workerSnapshot(ctx, stale, now); e == nil {
		t.Fatal("stale Flux")
	}
	partial := p.Clone()
	partial.Assignments = append(partial.Assignments, workeripc.Assignment{FluxID: "not-found", Revision: 1})
	if out, e := s.workerSnapshot(ctx, partial, now); e == nil || len(out.Fluxes) != 0 {
		t.Fatal("partial snapshot", e)
	}
	put("origin", 1)
	newer, e := s.workerSnapshot(ctx, p, now)
	if e != nil || newer.Fluxes[0].Pins[0].Revision != 2 || pins[0].Revision != 1 {
		t.Fatal(newer, e)
	}
	if e = v.SetGrant(ctx, a, rec.ID, d.ID, false, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.workerSnapshot(ctx, p, now); e == nil {
		t.Fatal("revoked credential")
	}
	if e = v.SetGrant(ctx, a, rec.ID, d.ID, true, now); e != nil {
		t.Fatal(e)
	}
	g.Enabled = false
	if _, e = s.PutWorkerGroup(ctx, a, g, 1, now); e != nil {
		t.Fatal(e)
	}
	if _, e = s.workerSnapshot(ctx, p, now); e == nil {
		t.Fatal("stale/disabled group")
	}
}
