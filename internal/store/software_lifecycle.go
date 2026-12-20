package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"reflect"
	"time"
)

type SoftwareOperation struct {
	Request         software.LifecycleRequest  `json:"request"`
	Receipt         *software.LifecycleReceipt `json:"receipt,omitempty"`
	Delivery        *AgentDelivery             `json:"delivery,omitempty"`
	CancelRequested bool                       `json:"cancel_requested,omitempty"`
	Phase           string                     `json:"phase"`
	UpdatedAt       int64                      `json:"updated_at"`
}
type DeploymentObservation struct {
	Receipt    software.LifecycleReceipt `json:"receipt"`
	ObservedAt int64                     `json:"observed_at"`
}

func operation(ctx context.Context, q queryer, id string) (SoftwareOperation, error) {
	var o SoftwareOperation
	var raw []byte
	var phase string
	var at int64
	if !software.ValidDigest(id) {
		return o, software.ErrInvalid
	}
	e := q.QueryRowContext(ctx, "SELECT metadata,phase,updated_at FROM software_operations WHERE id=?", id).Scan(&raw, &phase, &at)
	if errors.Is(e, sql.ErrNoRows) {
		return o, ErrNotFound
	}
	if e != nil {
		return o, e
	}
	if len(raw) > 256<<10 || json.Unmarshal(raw, &o) != nil || !o.Request.Valid() || o.Request.ID != id || o.Phase != phase || o.UpdatedAt != at {
		return SoftwareOperation{}, software.ErrInvalid
	}
	return o, nil
}
func (s *Store) SoftwareOperation(ctx context.Context, id string) (SoftwareOperation, error) {
	return operation(ctx, s.db, id)
}
func (s *Store) ListSoftwareOperations(ctx context.Context, id string, limit int) ([]SoftwareOperation, error) {
	if !software.ValidID(id) || limit < 1 || limit > 100 {
		return nil, software.ErrInvalid
	}
	rows, e := s.db.QueryContext(ctx, "SELECT metadata,phase,updated_at FROM software_operations WHERE deployment_id=? ORDER BY updated_at DESC,id DESC LIMIT ?", id, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []SoftwareOperation{}
	for rows.Next() {
		var o SoftwareOperation
		var raw []byte
		var phase string
		var at int64
		if e = rows.Scan(&raw, &phase, &at); e != nil {
			return nil, e
		}
		if len(raw) > 256<<10 || json.Unmarshal(raw, &o) != nil || !o.Request.Valid() || o.Request.Plan.DeploymentID != id || phase != o.Phase || at != o.UpdatedAt {
			return nil, software.ErrInvalid
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
func observation(ctx context.Context, q queryer, id string) (*DeploymentObservation, error) {
	var raw []byte
	var at int64
	var rev uint64
	var digest sql.NullString
	e := q.QueryRowContext(ctx, "SELECT observation,observed_at,revision,digest FROM software_deployment_observations WHERE deployment_id=?", id).Scan(&raw, &at, &rev, &digest)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var o DeploymentObservation
	if len(raw) > 8192 || json.Unmarshal(raw, &o) != nil || o.ObservedAt != at || !software.ValidDigest(o.Receipt.OperationID) || !software.ValidDigest(o.Receipt.RequestHash) {
		return nil, software.ErrInvalid
	}
	if o.Receipt.Active != nil {
		if !digest.Valid || digest.String != o.Receipt.Active.Digest || rev != o.Receipt.Active.Revision || !o.Receipt.Active.Valid() {
			return nil, software.ErrInvalid
		}
	} else if digest.Valid {
		return nil, software.ErrInvalid
	}
	return &o, nil
}
func (s *Store) SoftwareObservation(ctx context.Context, id string) (*DeploymentObservation, error) {
	if !software.ValidID(id) {
		return nil, software.ErrInvalid
	}
	return observation(ctx, s.db, id)
}
func historicalLifecyclePlan(ctx context.Context, tx *sql.Tx, p software.InstallPlan, t software.InstallTarget, now time.Time) error {
	if p.CheckHistoricalTarget(t) != nil {
		return ErrDenied
	}
	current, e := softwareGet[software.Definition](ctx, tx, definitionTable, p.SoftwareID, 0)
	if e != nil {
		return e
	}
	if !current.Definition.Enabled || current.Definition.Trust.Mode == software.RetainOnly {
		return ErrDenied
	}
	reg, e := softwareGet[software.Registry](ctx, tx, registryTable, current.Definition.RegistryID, 0)
	if e != nil {
		return e
	}
	if !reg.Definition.Enabled || reg.Revision != current.Definition.RegistryRevision {
		return ErrDenied
	}
	if e = checkSoftwarePin(ctx, tx, current.Definition.Trust.Key, "verification-key", now); e != nil {
		return e
	}
	old, e := softwareGet[software.Definition](ctx, tx, definitionTable, p.SoftwareID, p.SoftwareRevision)
	if e != nil {
		return e
	}
	if e = checkSoftwarePin(ctx, tx, old.Definition.Trust.Key, "verification-key", now); e != nil {
		return e
	}
	var state, outcome string
	var raw []byte
	var size int64
	e = tx.QueryRowContext(ctx, `SELECT a.state,a.size,v.outcome,v.evidence FROM software_artifacts a JOIN software_verifications v ON v.digest=a.digest
 JOIN software_release_artifacts l ON l.digest=a.digest WHERE a.digest=? AND v.id=? AND v.software_id=? AND v.software_revision=? AND l.release_id=? AND l.asset_id=?`, p.Digest, p.VerificationID, p.SoftwareID, p.SoftwareRevision, p.ReleaseID, p.AssetID).Scan(&state, &size, &outcome, &raw)
	if e != nil {
		return e
	}
	var ev software.Evidence
	if state != "verified" || size != p.Size || (outcome != software.OutcomeIntegrity && outcome != software.OutcomeSigned) || len(raw) > software.MaxMetadataBytes || json.Unmarshal(raw, &ev) != nil || ev.Outcome != outcome || ev.ReleaseID != p.ReleaseID || ev.AssetID != p.AssetID || ev.Digest != p.Digest || ev.Size != p.Size || !reflect.DeepEqual(ev.Policy, old.Definition.Trust) || !reflect.DeepEqual(ev.Proof, p.Proof) {
		return ErrDenied
	}
	return nil
}
func lifecyclePermission(kind string) security.Permission {
	if kind == "rollback" {
		return security.SoftwareRollback
	}
	return security.SoftwareDeploy
}
func (s *Store) BeginSoftwareOperation(ctx context.Context, a SessionActor, id, kind string, rev uint64, now time.Time) (SoftwareOperation, error) {
	targets, e := software.CheckDeploymentHost()
	if e != nil {
		return SoftwareOperation{}, e
	}
	head, e := s.SoftwareDeployment(ctx, id, 0)
	if e != nil {
		return SoftwareOperation{}, e
	}
	t, e := software.FindInstallTarget(targets, head.TargetID)
	if e != nil {
		return SoftwareOperation{}, e
	}
	return s.beginSoftwareOperation(ctx, a, id, kind, rev, t, now)
}
func (s *Store) beginSoftwareOperation(ctx context.Context, a SessionActor, id, kind string, rev uint64, t software.InstallTarget, now time.Time) (SoftwareOperation, error) {
	var o SoftwareOperation
	if !software.ValidID(id) || rev == 0 || (kind != "activate" && kind != "rollback") || !t.Valid() || t.Lifecycle == nil {
		return o, software.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return o, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, lifecyclePermission(kind), true, now); e != nil {
		return o, e
	}
	head, e := getDeployment(ctx, tx, id, 0)
	if e != nil {
		return o, e
	}
	if head.TargetID != t.ID {
		return o, ErrConflict
	}
	var count, active int
	if e = tx.QueryRowContext(ctx, "SELECT count(*),COALESCE(sum(CASE WHEN phase IN ('requested','recovery-required') THEN 1 ELSE 0 END),0) FROM software_operations WHERE deployment_id=?", id).Scan(&count, &active); e != nil {
		return o, e
	}
	if active > 0 {
		return o, software.ErrBusy
	}
	if count >= 256 {
		return o, software.ErrLimit
	}
	obs, e := observation(ctx, tx, id)
	if e != nil {
		return o, e
	}
	var previous *software.InstallPlan
	if obs != nil && obs.Receipt.Active != nil {
		p, e := getDeployment(ctx, tx, id, obs.Receipt.Active.Revision)
		if e != nil {
			return o, e
		}
		if p.Ref() != *obs.Receipt.Active {
			return o, software.ErrInvalid
		}
		if e = historicalLifecyclePlan(ctx, tx, p, t, now); e != nil {
			return o, e
		}
		previous = &p
	}
	var plan software.InstallPlan
	if kind == "activate" {
		if head.Revision != rev {
			return o, ErrConflict
		}
		plan, e = deploymentPlan(ctx, tx, id, rev, t, head.PublicationID, head.PublicationRevision, now)
		if e != nil {
			return o, e
		}
		if !reflect.DeepEqual(head, plan) {
			return o, ErrConflict
		}
	} else {
		if previous == nil || previous.Revision == rev {
			return o, ErrConflict
		}
		plan, e = getDeployment(ctx, tx, id, rev)
		if e != nil {
			return o, e
		}
		var n int
		if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM software_operations WHERE deployment_id=? AND phase IN ('healthy','rolled-back') AND json_extract(CAST(metadata AS TEXT),'$.receipt.active.revision')=? AND json_extract(CAST(metadata AS TEXT),'$.receipt.active.digest')=?`, id, rev, plan.Digest).Scan(&n); e != nil {
			return o, e
		}
		if n < 1 {
			return o, ErrConflict
		}
		if e = historicalLifecyclePlan(ctx, tx, plan, t, now); e != nil {
			return o, e
		}
	}
	random := make([]byte, 32)
	if _, e = rand.Read(random); e != nil {
		return o, e
	}
	req := software.LifecycleRequest{ID: hex.EncodeToString(random), Sequence: uint64(count) + 1, Kind: kind, TargetFingerprint: t.Fingerprint(), Plan: plan, Previous: previous}
	if e = req.CheckTarget(t); e != nil {
		return o, e
	}
	o = SoftwareOperation{Request: req, Phase: "requested", UpdatedAt: now.Unix()}
	raw, e := json.Marshal(o)
	if e != nil {
		return o, e
	}
	var prev any
	if previous != nil {
		prev = previous.Digest
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO software_jobs(id,kind,state,definition,created_at,updated_at) VALUES(?,'lifecycle','pending',?,?,?)", req.ID, raw, now.Unix(), now.Unix()); e != nil {
		return o, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO software_operations(id,deployment_id,job_id,previous_digest,next_digest,phase,metadata,updated_at) VALUES(?,?,?,?,?,?,?,?)", req.ID, id, req.ID, prev, plan.Digest, o.Phase, raw, o.UpdatedAt); e != nil {
		return o, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "software.lifecycle.request", req.ID, "success"); e != nil {
		return o, e
	}
	return o, tx.Commit()
}
func (s *Store) ExportSoftwareOperation(ctx context.Context, a SessionActor, id string, now time.Time) (software.LifecycleRequest, error) {
	targets, e := software.CheckDeploymentHost()
	if e != nil {
		return software.LifecycleRequest{}, e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return software.LifecycleRequest{}, e
	}
	defer tx.Rollback()
	o, e := operation(ctx, tx, id)
	if e != nil {
		return o.Request, e
	}
	if _, e = requireActor(ctx, tx, a, lifecyclePermission(o.Request.Kind), true, now); e != nil {
		return o.Request, e
	}
	if o.CancelRequested || o.Phase != "requested" && o.Phase != "recovery-required" {
		return o.Request, ErrConflict
	}
	t, e := software.FindInstallTarget(targets, o.Request.Plan.TargetID)
	if e != nil || o.Request.CheckTarget(t) != nil {
		return o.Request, ErrConflict
	}
	if o.Phase == "requested" && o.Request.Kind == "activate" {
		p, e := deploymentPlan(ctx, tx, o.Request.Plan.DeploymentID, o.Request.Plan.Revision, t, o.Request.Plan.PublicationID, o.Request.Plan.PublicationRevision, now)
		if e != nil {
			return o.Request, e
		}
		if !reflect.DeepEqual(p, o.Request.Plan) {
			return o.Request, ErrConflict
		}
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "software.lifecycle.export", id, "success"); e != nil {
		return o.Request, e
	}
	return o.Request, tx.Commit()
}
func (s *Store) ImportSoftwareReceipt(ctx context.Context, a SessionActor, id string, receipt software.LifecycleReceipt, now time.Time) (SoftwareOperation, error) {
	targets, e := software.CheckDeploymentHost()
	if e != nil {
		return SoftwareOperation{}, e
	}
	o, e := s.SoftwareOperation(ctx, id)
	if e != nil {
		return o, e
	}
	t, e := software.FindInstallTarget(targets, o.Request.Plan.TargetID)
	if e != nil {
		return o, e
	}
	return s.importSoftwareReceipt(ctx, a, id, receipt, t, now)
}
func (s *Store) importSoftwareReceipt(ctx context.Context, a SessionActor, id string, r software.LifecycleReceipt, t software.InstallTarget, now time.Time) (SoftwareOperation, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return SoftwareOperation{}, e
	}
	defer tx.Rollback()
	o, e := operation(ctx, tx, id)
	if e != nil {
		return o, e
	}
	if _, e = requireActor(ctx, tx, a, lifecyclePermission(o.Request.Kind), true, now); e != nil {
		return o, e
	}
	return applySoftwareReceipt(ctx, tx, o, r, t, now, "human", a.UserID)
}
func applySoftwareReceipt(ctx context.Context, tx *sql.Tx, o SoftwareOperation, r software.LifecycleReceipt, t software.InstallTarget, now time.Time, actorKind, actorID string) (SoftwareOperation, error) {
	id := o.Request.ID
	if e := r.Verify(o.Request, t); e != nil {
		return o, ErrDenied
	}
	if o.Receipt != nil && reflect.DeepEqual(*o.Receipt, r) {
		return o, tx.Commit()
	}
	if o.Phase != "requested" && o.Phase != "recovery-required" {
		return o, ErrConflict
	}
	if o.Phase == "recovery-required" && (r.Status == "healthy" || r.Status == "cancelled") {
		return o, ErrConflict
	}
	o.Receipt = &r
	o.Phase = r.Status
	o.UpdatedAt = now.Unix()
	raw, e := json.Marshal(o)
	if e != nil {
		return o, e
	}
	state := "failed"
	if r.Status == "healthy" {
		state = "succeeded"
	} else if r.Status == "recovery-required" {
		state = "recovery-required"
	} else if r.Status == "cancelled" {
		state = "cancelled"
	}
	if _, e = tx.ExecContext(ctx, "UPDATE software_operations SET phase=?,metadata=?,updated_at=? WHERE id=?", o.Phase, raw, o.UpdatedAt, id); e != nil {
		return o, e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE software_jobs SET state=?,definition=?,updated_at=? WHERE id=? AND kind='lifecycle'", state, raw, o.UpdatedAt, id); e != nil {
		return o, e
	}
	if r.Status != "cancelled" {
		var digest any
		rev := o.Request.Plan.Revision
		if r.Active != nil {
			digest = r.Active.Digest
			rev = r.Active.Revision
		}
		observed, e := json.Marshal(DeploymentObservation{Receipt: r, ObservedAt: now.Unix()})
		if e != nil {
			return o, e
		}
		if _, e = tx.ExecContext(ctx, "INSERT INTO software_deployment_observations(deployment_id,revision,digest,observation,observed_at) VALUES(?,?,?,?,?) ON CONFLICT(deployment_id) DO UPDATE SET revision=excluded.revision,digest=excluded.digest,observation=excluded.observation,observed_at=excluded.observed_at", o.Request.Plan.DeploymentID, rev, digest, observed, now.Unix()); e != nil {
			return o, e
		}
	}
	if e = audit(ctx, tx, now, actorKind, actorID, "software.lifecycle.receipt", id, r.Status); e != nil {
		return o, e
	}
	return o, tx.Commit()
}
