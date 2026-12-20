package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"reflect"
	"time"
)

type AgentDelivery struct {
	ClientID    string `json:"client_id"`
	ClaimedAt   int64  `json:"claimed_at"`
	LastCheckAt int64  `json:"last_check_at,omitempty"`
	AdmittedAt  int64  `json:"admitted_at,omitempty"`
	Blocked     bool   `json:"blocked"`
}
type AgentContact struct {
	ClientID   string `json:"client_id"`
	LastPollAt int64  `json:"last_poll_at"`
}

func agentTarget(id string) (software.InstallTarget, error) {
	targets, e := software.CheckDeploymentHost()
	if e != nil {
		return software.InstallTarget{}, e
	}
	t, e := software.FindInstallTarget(targets, id)
	if e != nil || t.Lifecycle == nil || t.Lifecycle.Online == nil {
		return software.InstallTarget{}, ErrDenied
	}
	return t, nil
}
func authorizeAgent(ctx context.Context, tx *sql.Tx, t software.InstallTarget, hash []byte, now time.Time) (security.Principal, error) {
	if !t.Valid() || t.Lifecycle == nil || t.Lifecycle.Online == nil {
		return security.Principal{}, ErrDenied
	}
	p, d, e := authorizeClientTokenTx(ctx, tx, hash, security.AccessRequest{Scope: security.Scope{Resource: "software-target:" + t.ID, Action: "invoke"}, Method: "POST"}, now)
	if e != nil {
		return p, e
	}
	if !p.Valid() || p.Kind != security.Client || !d.Allowed || p.ID != t.Lifecycle.Online.ClientID {
		return p, ErrDenied
	}
	return p, nil
}
func persistDelivery(ctx context.Context, tx *sql.Tx, o SoftwareOperation) error {
	raw, e := json.Marshal(o)
	if e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE software_operations SET metadata=?,updated_at=? WHERE id=?", raw, o.UpdatedAt, o.Request.ID); e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, "UPDATE software_jobs SET definition=?,updated_at=? WHERE id=? AND kind='lifecycle'", raw, o.UpdatedAt, o.Request.ID)
	return e
}
func readAgentContact(ctx context.Context, q queryer, id string) (AgentContact, error) {
	var c AgentContact
	var raw string
	e := q.QueryRowContext(ctx, "SELECT value FROM platform_settings WHERE key=?", "software.agent.contact."+id).Scan(&raw)
	if errors.Is(e, sql.ErrNoRows) {
		return c, nil
	}
	if e != nil {
		return c, e
	}
	if len(raw) > 1024 || json.Unmarshal([]byte(raw), &c) != nil || !security.ValidPolicyID(c.ClientID) || c.LastPollAt <= 0 {
		return AgentContact{}, software.ErrInvalid
	}
	return c, nil
}
func recordAgentContact(ctx context.Context, tx *sql.Tx, id, client string, now time.Time) error {
	c, e := readAgentContact(ctx, tx, id)
	if e != nil {
		return e
	}
	if c.ClientID == client && now.Unix()-c.LastPollAt < 60 {
		return nil
	}
	raw, e := json.Marshal(AgentContact{ClientID: client, LastPollAt: now.Unix()})
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO platform_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", "software.agent.contact."+id, string(raw))
	return e
}
func agentEligible(ctx context.Context, tx *sql.Tx, o SoftwareOperation, t software.InstallTarget, now time.Time) error {
	if o.CancelRequested || o.Phase != "requested" || o.Request.CheckTarget(t) != nil {
		return ErrConflict
	}
	p := o.Request.Plan
	if o.Request.Previous != nil {
		if e := historicalLifecyclePlan(ctx, tx, *o.Request.Previous, t, now); e != nil {
			return e
		}
	}
	if o.Request.Kind == "activate" {
		head, e := getDeployment(ctx, tx, p.DeploymentID, 0)
		if e != nil {
			return e
		}
		if !reflect.DeepEqual(head, p) {
			return ErrConflict
		}
		current, e := deploymentPlan(ctx, tx, p.DeploymentID, p.Revision, t, p.PublicationID, p.PublicationRevision, now)
		if e != nil {
			return e
		}
		if !reflect.DeepEqual(current, p) {
			return ErrConflict
		}
	} else if e := historicalLifecyclePlan(ctx, tx, p, t, now); e != nil {
		return e
	}
	return nil
}
func agentBlocked(e error) bool {
	return errors.Is(e, ErrDenied) || errors.Is(e, ErrConflict) || errors.Is(e, ErrNotFound) || errors.Is(e, sql.ErrNoRows) || errors.Is(e, software.ErrInvalid)
}
func (s *Store) ClaimSoftwareAgent(ctx context.Context, id string, hash []byte, now time.Time) (*software.AgentClaim, error) {
	t, e := agentTarget(id)
	if e != nil {
		return nil, e
	}
	return s.claimSoftwareAgent(ctx, t, hash, now)
}
func (s *Store) claimSoftwareAgent(ctx context.Context, t software.InstallTarget, hash []byte, now time.Time) (*software.AgentClaim, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	p, e := authorizeAgent(ctx, tx, t, hash, now)
	if e != nil {
		if errors.Is(e, ErrDenied) {
			_ = tx.Commit()
		}
		return nil, e
	}
	if e = recordAgentContact(ctx, tx, t.ID, p.ID, now); e != nil {
		return nil, e
	}
	// A target has at most one deployment and one pending operation.
	var id string
	e = tx.QueryRowContext(ctx, `SELECT id FROM software_operations WHERE phase IN ('requested','recovery-required') AND json_extract(CAST(metadata AS TEXT),'$.request.plan.target_id')=? ORDER BY id LIMIT 1`, t.ID).Scan(&id)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, tx.Commit()
	}
	if e != nil {
		return nil, e
	}
	o, e := operation(ctx, tx, id)
	if e != nil {
		return nil, e
	}
	if o.Request.Plan.TargetID != t.ID || o.Request.CheckTarget(t) != nil {
		return nil, ErrConflict
	}
	if o.Delivery != nil && o.Delivery.ClientID != p.ID {
		return nil, ErrConflict
	}
	mode := "execute"
	if e = agentEligible(ctx, tx, o, t, now); e != nil {
		if !agentBlocked(e) {
			return nil, e
		}
		mode = "recover-only"
	}
	changed := o.Delivery == nil
	if changed {
		o.Delivery = &AgentDelivery{ClientID: p.ID, ClaimedAt: now.Unix()}
	}
	blocked := mode != "execute"
	if changed || o.Delivery.Blocked != blocked {
		o.Delivery.Blocked = blocked
		o.UpdatedAt = now.Unix()
		if e = persistDelivery(ctx, tx, o); e != nil {
			return nil, e
		}
		if e = audit(ctx, tx, now, "client", p.ID, "software.agent.claim", id, mode); e != nil {
			return nil, e
		}
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return &software.AgentClaim{Request: o.Request, Mode: mode}, nil
}
func (s *Store) AdmitSoftwareAgent(ctx context.Context, id string, hash []byte, input software.AgentAdmission, now time.Time) error {
	t, e := agentTarget(id)
	if e != nil {
		return e
	}
	return s.admitSoftwareAgent(ctx, t, hash, input, now)
}
func (s *Store) admitSoftwareAgent(ctx context.Context, t software.InstallTarget, hash []byte, input software.AgentAdmission, now time.Time) error {
	if !input.Valid() {
		return software.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	p, e := authorizeAgent(ctx, tx, t, hash, now)
	if e != nil {
		if errors.Is(e, ErrDenied) {
			_ = tx.Commit()
		}
		return e
	}
	o, e := operation(ctx, tx, input.OperationID)
	if e != nil {
		return e
	}
	if o.Request.Plan.TargetID != t.ID || o.Request.Hash() != input.RequestHash || o.Delivery == nil || o.Delivery.ClientID != p.ID {
		return ErrDenied
	}
	e = agentEligible(ctx, tx, o, t, now)
	blocked := e != nil
	if blocked && !agentBlocked(e) {
		return e
	}
	changed := o.Delivery.Blocked != blocked || o.Delivery.LastCheckAt == 0
	o.Delivery.Blocked = blocked
	o.Delivery.LastCheckAt = now.Unix()
	if !blocked && o.Delivery.AdmittedAt == 0 {
		o.Delivery.AdmittedAt = now.Unix()
	}
	o.UpdatedAt = now.Unix()
	if pe := persistDelivery(ctx, tx, o); pe != nil {
		return pe
	}
	if changed {
		result := "allowed"
		if blocked {
			result = "denied"
		}
		if pe := audit(ctx, tx, now, "client", p.ID, "software.agent.admit", o.Request.ID, result); pe != nil {
			return pe
		}
	}
	if pe := tx.Commit(); pe != nil {
		return pe
	}
	if blocked {
		return ErrDenied
	}
	return nil
}
func (s *Store) ImportAgentReceipt(ctx context.Context, id string, hash []byte, r software.LifecycleReceipt, now time.Time) (SoftwareOperation, error) {
	t, e := agentTarget(id)
	if e != nil {
		return SoftwareOperation{}, e
	}
	return s.importAgentReceipt(ctx, t, hash, r, now)
}
func (s *Store) importAgentReceipt(ctx context.Context, t software.InstallTarget, hash []byte, r software.LifecycleReceipt, now time.Time) (SoftwareOperation, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return SoftwareOperation{}, e
	}
	defer tx.Rollback()
	p, e := authorizeAgent(ctx, tx, t, hash, now)
	if e != nil {
		if errors.Is(e, ErrDenied) {
			_ = tx.Commit()
		}
		return SoftwareOperation{}, e
	}
	o, e := operation(ctx, tx, r.OperationID)
	if e != nil {
		return o, e
	}
	if o.Request.Plan.TargetID != t.ID || o.Delivery == nil || o.Delivery.ClientID != p.ID {
		return SoftwareOperation{}, ErrDenied
	}
	if r.Status == "healthy" && o.Delivery.AdmittedAt == 0 {
		return SoftwareOperation{}, ErrDenied
	}
	return applySoftwareReceipt(ctx, tx, o, r, t, now, "client", p.ID)
}

// Cancellation is a request for a host-confirmed safe outcome. It does not
// release the operation lock, remove rollback references or assert a stop.
func (s *Store) RequestSoftwareCancellation(ctx context.Context, a SessionActor, id string, now time.Time) (SoftwareOperation, error) {
	targets, e := software.CheckDeploymentHost()
	if e != nil {
		return SoftwareOperation{}, e
	}
	op, e := s.SoftwareOperation(ctx, id)
	if e != nil {
		return op, e
	}
	t, e := software.FindInstallTarget(targets, op.Request.Plan.TargetID)
	if e != nil {
		return op, e
	}
	return s.requestSoftwareCancellation(ctx, a, id, t, now)
}
func (s *Store) requestSoftwareCancellation(ctx context.Context, a SessionActor, id string, t software.InstallTarget, now time.Time) (SoftwareOperation, error) {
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
	if t.ID != o.Request.Plan.TargetID || t.Lifecycle == nil || t.Lifecycle.Online == nil || o.Request.CheckTarget(t) != nil || o.Phase != "requested" {
		return o, ErrConflict
	}
	if o.CancelRequested {
		return o, tx.Commit()
	}
	o.CancelRequested = true
	o.UpdatedAt = now.Unix()
	if e = persistDelivery(ctx, tx, o); e != nil {
		return o, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "software.agent.cancel-request", id, "success"); e != nil {
		return o, e
	}
	return o, tx.Commit()
}
