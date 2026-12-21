package store

import (
	"context"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
)

type ReconcileMember struct {
	Key            string     `json:"key"`
	FluxID         string     `json:"flux_id"`
	ActualRevision uint64     `json:"actual_revision"`
	DesiredEnabled bool       `json:"desired_enabled"`
	ActualEnabled  bool       `json:"actual_enabled"`
	Configuration  string     `json:"configuration"`
	Record         FluxRecord `json:"-"`
}
type ReconcileStatus struct {
	ID                string            `json:"id"`
	Revision          uint64            `json:"revision"`
	BlueprintRevision uint64            `json:"blueprint_revision"`
	Dependencies      string            `json:"dependencies"`
	Members           []ReconcileMember `json:"members"`
}

// Status compares the approved plan with durable Flux definitions, not
// runtime state. The orchestrator adds live observation separately.
func (s *Store) ReconciliationStatus(ctx context.Context, id string, now time.Time) (ReconcileStatus, error) {
	var out ReconcileStatus
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	d, e := deploymentHead(ctx, tx, id)
	if e != nil {
		return out, e
	}
	rows, e := ownedFluxes(ctx, tx, id)
	if e != nil {
		return out, e
	}
	owned := map[string]ownedFlux{}
	for _, v := range rows {
		owned[v.Key] = v
	}
	if e = checkOwnedBaseline(d, owned); e != nil {
		return out, e
	}
	out = ReconcileStatus{ID: id, Revision: d.Revision, BlueprintRevision: d.Plan.Request.BlueprintRevision, Dependencies: "in_sync", Members: []ReconcileMember{}}
	expected := serviceMap(d.Plan)
	for _, v := range rows {
		rec := v.Record
		want, active := expected[v.Key]
		out.Members = append(out.Members, ReconcileMember{Key: v.Key, FluxID: rec.Definition.ID, ActualRevision: rec.Revision, DesiredEnabled: active && want.Enabled, ActualEnabled: rec.Definition.Enabled, Configuration: configurationDrift(rec.Definition, want, active), Record: rec})
	}
	plan := d.Plan
	if e = blueprintPins(ctx, tx, &plan, now); e != nil {
		if ctx.Err() != nil {
			return ReconcileStatus{}, ctx.Err()
		}
		out.Dependencies = "unavailable"
	} else if plan.Token != d.Plan.Token {
		out.Dependencies = "changed"
	}
	return out, nil
}

// Runtime recovery is restricted to the exact durable owned member. It
// cannot change desired state or undo an emergency stop.
func (s *Store) AuthorizeReconciliationRecovery(ctx context.Context, a SessionActor, id, fid string, deploymentRevision, fluxRevision uint64, now time.Time) (FluxRecord, error) {
	var out FluxRecord
	if deploymentRevision == 0 || fluxRevision == 0 || deploymentRevision > blueprint.MaxRevisions {
		return out, blueprint.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if e = reconcileActor(ctx, tx, a, now); e != nil {
		return out, e
	}
	d, e := deploymentHead(ctx, tx, id)
	if e != nil {
		return out, e
	}
	if d.Revision != deploymentRevision {
		return out, ErrConflict
	}
	rows, e := ownedFluxes(ctx, tx, id)
	if e != nil {
		return out, e
	}
	expected := serviceMap(d.Plan)
	for _, v := range rows {
		rec := v.Record
		if rec.Definition.ID != fid {
			continue
		}
		want, active := expected[v.Key]
		if rec.Revision != fluxRevision || configurationDrift(rec.Definition, want, active) == "unexpected_configuration" {
			return out, ErrConflict
		}
		if e = audit(ctx, tx, now, "human", a.UserID, "blueprint.recover", fid, "authorized"); e != nil {
			return out, e
		}
		if e = tx.Commit(); e != nil {
			return out, e
		}
		return rec, nil
	}
	return out, ErrNotFound
}
