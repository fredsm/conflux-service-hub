package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

const maxOwnedFluxes = 64
const maxReconciliationPlanBytes = 2 << 20

// Exactly one source is selected: a pinned Blueprint revision or a prior
// deployment revision. Rollback is a new forward reconciliation.
type ReconcileRequest struct {
	ID               string                    `json:"id"`
	ExpectedRevision uint64                    `json:"expected_revision"`
	Target           *blueprint.ResolveRequest `json:"target,omitempty"`
	RollbackRevision uint64                    `json:"rollback_revision,omitempty"`
	AllowRetire      bool                      `json:"allow_retire,omitempty"`
	AllowResume      bool                      `json:"allow_resume,omitempty"`
}

func (r ReconcileRequest) validate() error {
	if r.ID == "" || len(r.ID) > 63 || r.ExpectedRevision == 0 || r.ExpectedRevision > blueprint.MaxRevisions || (r.Target == nil) == (r.RollbackRevision == 0) || r.RollbackRevision > r.ExpectedRevision {
		return blueprint.ErrInvalid
	}
	if r.Target != nil && (r.Target.ID != r.ID || r.Target.Validate() != nil) {
		return blueprint.ErrInvalid
	}
	return nil
}

type ReconcileChange struct {
	Key            string          `json:"key"`
	FluxID         string          `json:"flux_id"`
	Action         string          `json:"action"`
	ActualRevision uint64          `json:"actual_revision"`
	ActualDigest   string          `json:"actual_digest,omitempty"`
	Definition     flux.Definition `json:"definition"`
	Drift          string          `json:"drift,omitempty"`
	Blocked        string          `json:"blocked,omitempty"`
}
type ReconcilePlan struct {
	Request ReconcileRequest  `json:"request"`
	Target  blueprint.Plan    `json:"target"`
	Changes []ReconcileChange `json:"changes"`
	Blocked bool              `json:"blocked"`
	Token   string            `json:"token,omitempty"`
}
type ReconcileResult struct {
	Deployment BlueprintDeployment `json:"deployment"`
	Replayed   bool                `json:"replayed"`
	Records    []FluxRecord        `json:"-"`
}

type ownedFlux struct {
	Key    string
	Record FluxRecord
}

func reconcileActor(ctx context.Context, tx *sql.Tx, a SessionActor, now time.Time) error {
	if _, e := requireActor(ctx, tx, a, security.BlueprintWrite, true, now); e != nil {
		return e
	}
	_, e := requireActor(ctx, tx, a, security.FluxWrite, true, now)
	return e
}
func deploymentHead(ctx context.Context, tx *sql.Tx, id string) (BlueprintDeployment, error) {
	return scanBlueprintDeployment(tx.QueryRowContext(ctx, "SELECT id,revision,blueprint_id,blueprint_revision,definition FROM blueprint_deployments WHERE id=?", id))
}
func deploymentAt(ctx context.Context, tx *sql.Tx, id string, rev uint64) (BlueprintDeployment, error) {
	return scanBlueprintDeployment(tx.QueryRowContext(ctx, "SELECT deployment_id,revision,blueprint_id,blueprint_revision,definition FROM blueprint_deployment_revisions WHERE deployment_id=? AND revision=?", id, rev))
}
func ownedFluxes(ctx context.Context, tx *sql.Tx, id string) ([]ownedFlux, error) {
	rows, e := tx.QueryContext(ctx, "SELECT o.service_key,o.flux_id,f.revision,f.definition FROM blueprint_flux_owners o LEFT JOIN fluxes f ON o.flux_id=f.id WHERE o.deployment_id=? ORDER BY o.service_key LIMIT ?", id, maxOwnedFluxes+1)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []ownedFlux{}
	for rows.Next() {
		var v ownedFlux
		var fid string
		var raw []byte
		if e = rows.Scan(&v.Key, &fid, &v.Record.Revision, &raw); e != nil {
			return nil, e
		}
		if fid != id+"-"+v.Key || json.Unmarshal(raw, &v.Record.Definition) != nil || v.Record.Definition.ID != fid || v.Record.Revision == 0 || v.Record.Definition.Validate() != nil || flux.ValidateManagedSettings(v.Record.Definition) != nil {
			return nil, ErrConflict
		}
		out = append(out, v)
		if len(out) > maxOwnedFluxes {
			return nil, ErrConflict
		}
	}
	return out, rows.Err()
}
func serviceMap(p blueprint.Plan) map[string]flux.Definition {
	out := map[string]flux.Definition{}
	for _, v := range p.Services {
		out[v.Key] = v.Definition
	}
	return out
}
func sameDefinition(a, b flux.Definition) bool {
	x, e := pinDigest(a)
	y, f := pinDigest(b)
	return e == nil && f == nil && x == y
}
func configurationDrift(actual flux.Definition, expected flux.Definition, active bool) string {
	if !active {
		if actual.Enabled {
			return "unexpected_configuration"
		}
		return "retired"
	}
	if sameDefinition(actual, expected) {
		return "in_sync"
	}
	if expected.Enabled && !actual.Enabled {
		expected.Enabled = false
		if sameDefinition(actual, expected) {
			return "safety_stopped"
		}
	}
	return "unexpected_configuration"
}
func checkOwnedBaseline(current BlueprintDeployment, owned map[string]ownedFlux) error {
	for _, v := range current.Plan.Services {
		o, ok := owned[v.Key]
		if !ok || o.Record.Definition.ID != v.Definition.ID {
			return ErrConflict
		}
	}
	return nil
}

// Recompute the complete bounded plan under one transaction, including
// ownership, current Flux revision/digest, target dependency pins, and all
// write admission checks. The caller rolls preview back.
func (s *Store) reconcileTx(ctx context.Context, tx *sql.Tx, a SessionActor, r ReconcileRequest, now time.Time) (ReconcilePlan, []FluxRecord, BlueprintDeployment, error) {
	p := ReconcilePlan{Request: r, Changes: []ReconcileChange{}}
	var current BlueprintDeployment
	if e := r.validate(); e != nil {
		return p, nil, current, e
	}
	if e := reconcileActor(ctx, tx, a, now); e != nil {
		return p, nil, current, e
	}
	current, e := deploymentHead(ctx, tx, r.ID)
	if e != nil {
		return p, nil, current, e
	}
	if current.Revision != r.ExpectedRevision {
		return p, nil, current, ErrConflict
	}
	var target blueprint.ResolveRequest
	if r.Target != nil {
		target = *r.Target
	} else {
		old, e := deploymentAt(ctx, tx, r.ID, r.RollbackRevision)
		if e != nil {
			return p, nil, current, e
		}
		target = old.Plan.Request
	}
	if target.BlueprintID != current.Plan.Request.BlueprintID {
		return p, nil, current, ErrConflict
	}
	src, e := scanBlueprint(tx.QueryRowContext(ctx, "SELECT blueprint_id,revision,definition FROM blueprint_revisions WHERE blueprint_id=? AND revision=?", target.BlueprintID, target.BlueprintRevision))
	if e != nil {
		return p, nil, current, e
	}
	p.Target, e = blueprint.Resolve(src.Definition, target)
	if e != nil {
		return p, nil, current, e
	}
	if e = blueprintPins(ctx, tx, &p.Target, now); e != nil {
		return p, nil, current, e
	}
	rows, e := ownedFluxes(ctx, tx, r.ID)
	if e != nil {
		return p, nil, current, e
	}
	owned := map[string]ownedFlux{}
	for _, v := range rows {
		owned[v.Key] = v
	}
	if e = checkOwnedBaseline(current, owned); e != nil {
		return p, nil, current, e
	}
	old, next := serviceMap(current.Plan), serviceMap(p.Target)
	oldPins, e := pinDigest(current.Plan.Pins)
	if e != nil {
		return p, nil, current, e
	}
	newPins, e := pinDigest(p.Target.Pins)
	if e != nil {
		return p, nil, current, e
	}
	pinsChanged := oldPins != newPins
	add := func(c ReconcileChange) { p.Changes = append(p.Changes, c); p.Blocked = p.Blocked || c.Blocked != "" }
	existing := func(v ownedFlux, d flux.Definition, action string) (ReconcileChange, error) {
		digest, e := pinDigest(v.Record.Definition)
		prior, active := old[v.Key]
		c := ReconcileChange{Key: v.Key, FluxID: d.ID, Action: action, ActualRevision: v.Record.Revision, ActualDigest: digest, Definition: d, Drift: configurationDrift(v.Record.Definition, prior, active)}
		if c.Drift == "unexpected_configuration" {
			c.Blocked = "unexpected_configuration"
		}
		return c, e
	}
	// Retire removals in reverse dependency order, preserving the Flux, its
	// history and exclusive ownership. No deletion or resource teardown.
	for i := len(current.Plan.Services) - 1; i >= 0; i-- {
		v := current.Plan.Services[i]
		if _, ok := next[v.Key]; ok {
			continue
		}
		o := owned[v.Key]
		d := o.Record.Definition
		d.Enabled = false
		c, e := existing(o, d, "retire")
		if e != nil {
			return p, nil, current, e
		}
		if c.Blocked == "" && !r.AllowRetire {
			c.Blocked = "retirement_not_approved"
		}
		add(c)
	}
	// Already retired members still pin identity and actual state. A
	// previously retired service must never silently restart.
	for _, v := range rows {
		if _, ok := old[v.Key]; ok {
			continue
		}
		if _, ok := next[v.Key]; ok {
			continue
		}
		c, e := existing(v, v.Record.Definition, "retain_retired")
		if e != nil {
			return p, nil, current, e
		}
		add(c)
	}
	count := len(rows)
	for _, v := range p.Target.Services {
		d := v.Definition
		if o, ok := owned[v.Key]; ok {
			action := "update"
			if sameDefinition(o.Record.Definition, d) {
				action = "unchanged"
				// A changed dependency generation needs a new Flux revision even
				// when its definition bytes are unchanged, fencing old runtime leases.
				if pinsChanged {
					action = "refresh"
				}
			}
			c, e := existing(o, d, action)
			if e != nil {
				return p, nil, current, e
			}
			if c.Blocked == "" && d.Enabled && (c.Drift == "safety_stopped" || c.Drift == "retired") && !r.AllowResume {
				c.Blocked = "resume_not_approved"
			}
			add(c)
			continue
		}
		count++
		var collision bool
		if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM fluxes WHERE id=? UNION ALL SELECT 1 FROM flux_drafts WHERE id=?)", d.ID, d.ID).Scan(&collision); e != nil {
			return p, nil, current, e
		}
		c := ReconcileChange{Key: v.Key, FluxID: d.ID, Action: "create", Definition: d}
		if collision {
			c.Blocked = "identity_collision"
		}
		if count > maxOwnedFluxes {
			c.Blocked = "ownership_limit"
		}
		add(c)
	}
	// Seal exact plan BEFORE hypothetical writes. Tokens are not bearer
	// credentials. Even a blocked preview can be inspected, never applied.
	token, e := pinDigest(p)
	if e != nil {
		return p, nil, current, e
	}
	p.Token = token
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > maxReconciliationPlanBytes {
		return p, nil, current, blueprint.ErrInvalid
	}
	if p.Blocked {
		return p, nil, current, nil
	}
	records := []FluxRecord{}
	for _, c := range p.Changes {
		if c.Action == "unchanged" || c.Action == "retain_retired" {
			continue
		}
		if c.Action == "retire" && !owned[c.Key].Record.Definition.Enabled {
			continue
		}
		rec, e := s.saveFluxTx(ctx, tx, c.Definition, c.ActualRevision, now)
		if e != nil {
			return p, nil, current, e
		}
		records = append(records, rec)
		if c.Action == "create" {
			if _, e = tx.ExecContext(ctx, "INSERT INTO blueprint_flux_owners(flux_id,deployment_id,service_key) VALUES(?,?,?)", c.FluxID, r.ID, c.Key); e != nil {
				return p, nil, current, e
			}
		}
	}
	if (len(records) > 0 || p.Target.Token != current.Plan.Token) && current.Revision >= blueprint.MaxRevisions {
		return p, nil, current, ErrConflict
	}
	return p, records, current, nil
}
func (s *Store) PreviewReconciliation(ctx context.Context, a SessionActor, r ReconcileRequest, now time.Time) (ReconcilePlan, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return ReconcilePlan{}, e
	}
	defer tx.Rollback()
	p, _, _, e := s.reconcileTx(ctx, tx, a, r, now)
	return p, e
}

// Receipt replay never reactivates a service. A lost HTTP response can be
// retried even if the deployment advanced, without allocating a revision.
func receiptTx(ctx context.Context, tx *sql.Tx, r ReconcileRequest, token string) (ReconcileResult, error) {
	var id, digest string
	var rev uint64
	e := tx.QueryRowContext(ctx, "SELECT deployment_id,revision,request_digest FROM blueprint_reconciliation_receipts WHERE token=?", token).Scan(&id, &rev, &digest)
	if errors.Is(e, sql.ErrNoRows) {
		return ReconcileResult{}, ErrNotFound
	}
	if e != nil {
		return ReconcileResult{}, e
	}
	want, e := pinDigest(r)
	if e != nil {
		return ReconcileResult{}, e
	}
	if id != r.ID || want != digest {
		return ReconcileResult{}, ErrConflict
	}
	d, e := deploymentAt(ctx, tx, id, rev)
	return ReconcileResult{Deployment: d, Replayed: true}, e
}
func (s *Store) ReconciliationReceipt(ctx context.Context, a SessionActor, r ReconcileRequest, token string, now time.Time) (ReconcileResult, error) {
	if r.validate() != nil || len(token) != 64 {
		return ReconcileResult{}, blueprint.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return ReconcileResult{}, e
	}
	defer tx.Rollback()
	if e = reconcileActor(ctx, tx, a, now); e != nil {
		return ReconcileResult{}, e
	}
	return receiptTx(ctx, tx, r, token)
}
func (s *Store) CommitReconciliation(ctx context.Context, a SessionActor, r ReconcileRequest, token string, now time.Time) (ReconcileResult, error) {
	var out ReconcileResult
	if r.validate() != nil || len(token) != 64 {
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
	if replay, e := receiptTx(ctx, tx, r, token); !errors.Is(e, ErrNotFound) {
		return replay, e
	}
	p, records, current, e := s.reconcileTx(ctx, tx, a, r, now)
	if e != nil {
		return out, e
	}
	if p.Blocked || p.Token != token {
		return out, ErrConflict
	}
	if len(records) == 0 && p.Target.Token == current.Plan.Token {
		return ReconcileResult{Deployment: current}, nil
	}
	raw, e := json.Marshal(p.Target)
	if e != nil || len(raw) > blueprint.MaxPlanBytes {
		return out, blueprint.ErrInvalid
	}
	rev := current.Revision + 1
	q := p.Target.Request
	if _, e = tx.ExecContext(ctx, "UPDATE blueprint_deployments SET revision=?,blueprint_id=?,blueprint_revision=?,definition=? WHERE id=? AND revision=?", rev, q.BlueprintID, q.BlueprintRevision, raw, r.ID, current.Revision); e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO blueprint_deployment_revisions(deployment_id,revision,blueprint_id,blueprint_revision,definition) VALUES(?,?,?,?,?)", r.ID, rev, q.BlueprintID, q.BlueprintRevision, raw); e != nil {
		return out, e
	}
	digest, e := pinDigest(r)
	if e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO blueprint_reconciliation_receipts(token,deployment_id,revision,request_digest) VALUES(?,?,?,?)", token, r.ID, rev, digest); e != nil {
		return out, e
	}
	action := "blueprint.reconcile"
	if r.RollbackRevision != 0 {
		action = "blueprint.rollback"
	}
	if e = audit(ctx, tx, now, "human", a.UserID, action, r.ID, "success"); e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		return out, e
	}
	return ReconcileResult{Deployment: BlueprintDeployment{ID: r.ID, Revision: rev, Plan: p.Target}, Records: records}, nil
}
