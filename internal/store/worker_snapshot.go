package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/workeripc"
)

// WorkerSnapshot is the trusted Core's metadata-only registration source.
// All desired revisions, group limits and dependency pins are collected in
// one transaction. No draft, historical Flux revision, disabled Flux, or
// embedded placement can register. No Vault keys/values, policy database,
// physical storage access, DNS lookup, or runtime preparation are used.
func (s *Store) WorkerSnapshot(ctx context.Context, p workeripc.Plan) (workeripc.Snapshot, error) {
	return s.workerSnapshot(ctx, p, time.Now())
}
func (s *Store) workerSnapshot(ctx context.Context, p workeripc.Plan, now time.Time) (workeripc.Snapshot, error) {
	if p.Validate() != nil {
		return workeripc.Snapshot{}, flux.ErrPlacement
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return workeripc.Snapshot{}, e
	}
	defer tx.Rollback()
	out := workeripc.Snapshot{Plan: p.Clone(), Fluxes: make([]workeripc.FluxSnapshot, 0, len(p.Assignments))}
	if p.Mode == string(flux.SharedWorker) {
		g, e := scanWorkerGroup(tx.QueryRowContext(ctx, "SELECT id,revision,definition FROM worker_groups WHERE id=?", p.GroupID))
		if e != nil {
			return workeripc.Snapshot{}, e
		}
		if !g.Definition.Enabled || g.Revision != p.GroupRevision || len(p.Assignments) > g.Definition.MaxFluxes {
			return workeripc.Snapshot{}, ErrDenied
		}
		out.Limits = &workeripc.GroupLimits{MaxFluxes: g.Definition.MaxFluxes, MemoryBytes: g.Definition.MemoryBytes, CPUQuotaPercent: g.Definition.CPUQuotaPercent}
	}
	for _, a := range p.Assignments {
		var raw []byte
		var rev uint64
		if e = tx.QueryRowContext(ctx, "SELECT revision,definition FROM fluxes WHERE id=?", a.FluxID).Scan(&rev, &raw); e != nil {
			return workeripc.Snapshot{}, e
		}
		var d flux.Definition
		if rev != a.Revision || len(raw) > workeripc.MaxDefinition || json.Unmarshal(raw, &d) != nil || d.ID != a.FluxID || !d.Enabled || string(d.Runtime) != p.Mode || d.WorkerGroup != p.GroupID || d.WorkerGroupRevision != p.GroupRevision || d.ValidatePlacement() != nil {
			return workeripc.Snapshot{}, ErrDenied
		}
		metadata, e := flux.DraftSettingsDefinition(d)
		if e != nil {
			return workeripc.Snapshot{}, e
		}
		// Re-serialize known typed settings; never return an opaque settings blob.
		var settings any
		switch {
		case flux.IsHTTPType(d.Type):
			settings, e = flux.HTTPSettingsFor(metadata)
		case flux.IsDirectType(d.Type):
			settings, e = flux.DirectSettingsFor(metadata)
		case d.Type == flux.CDNType:
			settings, e = flux.CDNSettingsFor(metadata)
		default:
			return workeripc.Snapshot{}, flux.ErrPlacement
		}
		if e != nil {
			return workeripc.Snapshot{}, e
		}
		if e = validateManagedDraftDependencies(ctx, tx, d, now); e != nil {
			return workeripc.Snapshot{}, e
		}
		d.Settings, e = json.Marshal(settings)
		if e != nil {
			return workeripc.Snapshot{}, e
		}
		body, e := json.Marshal(d)
		if e != nil || len(body) > workeripc.MaxDefinition {
			return workeripc.Snapshot{}, flux.ErrPlacement
		}
		pins, e := workerDependencyPins(ctx, tx, d, now)
		if e != nil {
			return workeripc.Snapshot{}, e
		}
		out.Fluxes = append(out.Fluxes, workeripc.FluxSnapshot{Assignment: a, Definition: body, Pins: pins})
	}
	if e = out.Validate(p); e != nil {
		return workeripc.Snapshot{}, e
	}
	// A whole snapshot must be atomic, never partially returned on failure.
	if e = tx.Commit(); e != nil {
		return workeripc.Snapshot{}, e
	}
	return out, nil
}

func workerDependencyPins(ctx context.Context, tx *sql.Tx, d flux.Definition, now time.Time) ([]workeripc.Pin, error) {
	pins := map[workeripc.Pin]bool{}
	add := func(pin workeripc.Pin) error {
		pins[pin] = true
		if len(pins) > workeripc.MaxPins {
			return flux.ErrPlacement
		}
		return nil
	}
	// Pipeline definitions stay authoritative in the Core. A pin identifies the
	// exact immutable revision, not all revisions or a grant to run crypto.
	for _, p := range []struct {
		id  string
		rev uint64
	}{{d.RequestPipeline, d.RequestPipelineRevision}, {d.ResponsePipeline, d.ResponsePipelineRevision}} {
		if p.id != "" {
			if p.rev == 0 {
				return nil, flux.ErrPlacement
			}
			if e := add(workeripc.Pin{Kind: "pipeline", ID: p.id, Revision: p.rev}); e != nil {
				return nil, e
			}
		}
	}
	for _, ref := range d.SecretRefs {
		r, e := validateVaultReference(ctx, tx, d.ID, ref, now)
		if e != nil {
			return nil, e
		}
		if e = add(workeripc.Pin{Kind: "vault-reference", ID: r.ID, Revision: uint64(r.Revision), Version: uint64(r.Version)}); e != nil {
			return nil, e
		}
	}
	// Traverse only the TLS profiles reachable from exact typed resource refs.
	// TLS material pins are distinct from ordinary Flux Vault grants, and
	// explicitly do not give a worker permission to resolve those values.
	seen := map[string]bool{}
	var visit func(string, string, string) error
	visit = func(id, kind, usage string) error {
		r, e := getConnectivity(ctx, tx, id)
		if e != nil {
			return e
		}
		def := r.Definition
		if kind != "" && def.Kind != kind {
			return connectivity.ErrReference
		}
		if usage != "" && (def.Certificate == nil || def.Certificate.Usage != usage) {
			return connectivity.ErrReference
		}
		if seen[id] {
			return nil
		}
		seen[id] = true
		if e = add(workeripc.Pin{Kind: "resource", ID: id, Revision: uint64(r.Revision)}); e != nil {
			return e
		}
		for _, ref := range def.VaultReferences() {
			id, ok := ref.ID()
			if !ok {
				return connectivity.ErrTLSMaterial
			}
			record, e := getVault(ctx, tx, id)
			if e != nil {
				return e
			}
			typ := "certificate"
			if def.Certificate != nil {
				typ = "tls-keypair"
			}
			if record.Type != typ || !record.Enabled || (record.ExpiresAt != nil && *record.ExpiresAt <= now.Unix()) || ref.Version > record.Version {
				return connectivity.ErrTLSMaterial
			}
			var n int
			if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM vault_records WHERE id=? AND version=?", id, ref.Version).Scan(&n); e != nil {
				return e
			}
			if n != 1 {
				return connectivity.ErrTLSMaterial
			}
			if e = add(workeripc.Pin{Kind: "tls-material", ID: id, Revision: uint64(record.Revision), Version: uint64(ref.Version)}); e != nil {
				return e
			}
		}
		for _, ref := range def.ProfileReferences() {
			if e = visit(ref.ID, ref.Kind, ref.Usage); e != nil {
				return e
			}
		}
		return nil
	}
	for _, id := range d.ResourceRefs {
		if e := visit(id, "", ""); e != nil {
			return nil, e
		}
	}
	out := make([]workeripc.Pin, 0, len(pins))
	for pin := range pins {
		out = append(out, pin)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Revision != b.Revision {
			return a.Revision < b.Revision
		}
		return a.Version < b.Version
	})
	return out, nil
}
