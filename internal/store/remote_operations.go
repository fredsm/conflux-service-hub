package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/remoteagent"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

const maxRemoteOperations = 1024
const remoteOperationTTL = 60 * time.Second

type RemoteOperation struct {
	Task      remoteagent.Task    `json:"task"`
	State     string              `json:"state"`
	CreatedAt int64               `json:"created_at"`
	ExpiresAt int64               `json:"expires_at"`
	Result    *remoteagent.Result `json:"result,omitempty"`
}

const operationColumns = "id,assignment_id,assignment_revision,method,state,created_at,expires_at,result"

func scanRemoteOperation(row interface{ Scan(...any) error }) (RemoteOperation, error) {
	var o RemoteOperation
	var raw []byte
	e := row.Scan(&o.Task.ID, &o.Task.AssignmentID, &o.Task.AssignmentRevision, &o.Task.Method, &o.State, &o.CreatedAt, &o.ExpiresAt, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return o, ErrNotFound
	}
	if e != nil {
		return o, e
	}
	if !topology.ValidID(o.Task.ID) || !topology.ValidID(o.Task.AssignmentID) || o.Task.AssignmentRevision == 0 || o.Task.AssignmentRevision > maxRemoteAssignmentRevisions || (o.Task.Method != "GET" && o.Task.Method != "HEAD") || o.ExpiresAt <= o.CreatedAt {
		return RemoteOperation{}, remoteagent.ErrInvalid
	}
	switch o.State {
	case "queued", "dispatched", "succeeded", "failed", "expired", "cancelled":
	default:
		return RemoteOperation{}, remoteagent.ErrInvalid
	}
	if len(raw) > 0 {
		var r remoteagent.Result
		if remoteagent.Decode(raw, &r) != nil || r.Task != o.Task || o.State != "succeeded" {
			return RemoteOperation{}, remoteagent.ErrInvalid
		}
		o.Result = &r
	} else if o.State == "succeeded" {
		return RemoteOperation{}, remoteagent.ErrInvalid
	}
	return o, nil
}
func getRemoteOperation(ctx context.Context, tx *sql.Tx, id string) (RemoteOperation, error) {
	return scanRemoteOperation(tx.QueryRowContext(ctx, "SELECT "+operationColumns+" FROM remote_operations WHERE id=?", id))
}
func expireRemoteOperations(ctx context.Context, tx *sql.Tx, now time.Time, retention ...time.Duration) error {
	if _, e := tx.ExecContext(ctx, "UPDATE remote_operations SET state='expired' WHERE expires_at<=? AND state IN ('queued','dispatched')", now.Unix()); e != nil {
		return e
	}
	age:=24*time.Hour
 if len(retention)==1&&retention[0]>=age&&retention[0]<=720*time.Hour{age=retention[0]}
 _, e := tx.ExecContext(ctx, "DELETE FROM remote_operations WHERE created_at<? AND state NOT IN ('queued','dispatched')", now.Add(-age).Unix())
	return e
}

// A historical result is hidden if the live source or assignment has been
// fenced. An offline but otherwise authorized assignment may retain receipts.
func effectiveRemoteOperation(ctx context.Context, tx *sql.Tx, o RemoteOperation, now time.Time) (RemoteOperation, error) {
	r, e := remoteAssignment(ctx, tx, o.Task.AssignmentID)
	if e != nil {
		return o, e
	}
	if r.Revision != o.Task.AssignmentRevision {
		o.State = "cancelled"
		o.Result = nil
		return o, nil
	}
	g, _, e := liveRemoteGrant(ctx, tx, r, now, false)
	if remoteFenced(e) {
		o.State = "cancelled"
		o.Result = nil
		return o, nil
	}
	if e != nil {
		return o, e
	}
	if (o.State == "queued" || o.State == "dispatched") && o.ExpiresAt <= now.Unix() {
		o.State = "expired"
	}
	if o.Result != nil && !o.Result.Matches(g, o.Task) {
		return RemoteOperation{}, remoteagent.ErrInvalid
	}
	return o, nil
}
func (s *Store) QueueRemoteOperation(ctx context.Context, a SessionActor, t remoteagent.Task, now time.Time) (RemoteOperation, error) {
	var out RemoteOperation
	if !topology.ValidID(t.ID) || !topology.ValidID(t.AssignmentID) || t.AssignmentRevision == 0 || t.AssignmentRevision > maxRemoteAssignmentRevisions || (t.Method != "GET" && t.Method != "HEAD") {
		return out, remoteagent.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if e = remoteWorkActor(ctx, tx, a, now); e != nil {
		return out, e
	}
	if e = expireRemoteOperations(ctx, tx, now, s.remoteReceiptRetention()); e != nil {
		return out, e
	}
	old, e := getRemoteOperation(ctx, tx, t.ID)
	if e == nil {
		if old.Task != t {
			return out, ErrConflict
		}
		return effectiveRemoteOperation(ctx, tx, old, now)
	} else if !errors.Is(e, ErrNotFound) {
		return out, e
	}
	r, e := remoteAssignment(ctx, tx, t.AssignmentID)
	if e != nil {
		return out, e
	}
	if r.Revision != t.AssignmentRevision {
		return out, ErrConflict
	}
	g, _, e := liveRemoteGrant(ctx, tx, r, now, true)
	if e != nil {
		return out, e
	}
	if !g.Allows(t.Method) {
		return out, remoteagent.ErrInvalid
	}
	var count int
	if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM remote_operations").Scan(&count); e != nil {
		return out, e
	}
	if count >= maxRemoteOperations {
		return out, ErrConflict
	}
	if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM remote_operations WHERE assignment_id=? AND state IN ('queued','dispatched')", t.AssignmentID).Scan(&count); e != nil {
		return out, e
	}
	if count != 0 {
		return out, ErrConflict
	}
	out = RemoteOperation{Task: t, State: "queued", CreatedAt: now.Unix(), ExpiresAt: now.Add(remoteOperationTTL).Unix()}
	if _, e = tx.ExecContext(ctx, "INSERT INTO remote_operations(id,assignment_id,assignment_revision,method,state,created_at,expires_at) VALUES(?,?,?,?,?,?,?)", t.ID, t.AssignmentID, t.AssignmentRevision, t.Method, out.State, out.CreatedAt, out.ExpiresAt); e != nil {
		return RemoteOperation{}, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "remote_operation.queue", t.ID, "success"); e != nil {
		return RemoteOperation{}, e
	}
	if e = tx.Commit(); e != nil {
		return RemoteOperation{}, e
	}
	return out, nil
}
func (s *Store) RemoteOperation(ctx context.Context, id string, now time.Time) (RemoteOperation, error) {
	if !topology.ValidID(id) {
		return RemoteOperation{}, remoteagent.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return RemoteOperation{}, e
	}
	defer tx.Rollback()
	o, e := getRemoteOperation(ctx, tx, id)
	if e != nil {
		return o, e
	}
	return effectiveRemoteOperation(ctx, tx, o, now)
}

// Reconcile work within the already authenticated heartbeat transaction.
// Full replacement snapshots, no incremental commands, and no re-dispatch
// of an operation whose acknowledgement may have been lost.
func remoteWorkTx(ctx context.Context, tx *sql.Tx, h remoteagent.Heartbeat, cred AgentCredential, now time.Time, ack *remoteagent.Ack, retention ...time.Duration) error {
	if e := expireRemoteOperations(ctx, tx, now, retention...); e != nil {
		return e
	}
	rows, e := remoteAssignmentRows(ctx, tx, cred.NodeID)
	if e != nil {
		return e
	}
	grants := map[string]remoteagent.StaticGrant{}
	if h.StaticEnabled() {
		ack.LeaseSeconds = remoteagent.LeaseSeconds
	}
	for _, r := range rows {
		a := r.Definition
		var g remoteagent.StaticGrant
		valid := h.StaticEnabled() && a.Enabled && a.Fingerprint == cred.Fingerprint
		if valid {
			g, _, e = liveRemoteGrant(ctx, tx, r, now, false)
			if remoteFenced(e) {
				valid = false
			} else if e != nil {
				return e
			}
		}
		if !valid {
			// Do not cancel a new credential's assignments from an old credential.
			if a.Fingerprint == cred.Fingerprint {
				if _, e = tx.ExecContext(ctx, "UPDATE remote_operations SET state='cancelled' WHERE assignment_id=? AND state IN ('queued','dispatched')", a.ID); e != nil {
					return e
				}
			}
			continue
		}
		ack.Assignments = append(ack.Assignments, g)
		grants[a.ID] = g
		if len(ack.Assignments) > remoteagent.MaxAssignments {
			return remoteagent.ErrInvalid
		}
	}
	if h.Result != nil {
		result := *h.Result
		if g, ok := grants[result.Task.AssignmentID]; ok {
			o, e := getRemoteOperation(ctx, tx, result.Task.ID)
			if e != nil && !errors.Is(e, ErrNotFound) {
				return e
			}
			if e == nil && o.State == "dispatched" && o.Task.AssignmentID == g.ID && o.Task.AssignmentRevision == g.Revision && o.ExpiresAt > now.Unix() {
				state := "failed"
				var raw []byte
				if result.Matches(g, o.Task) {
					state = "succeeded"
					raw, e = json.Marshal(result)
					if e != nil {
						return e
					}
				}
				if _, e = tx.ExecContext(ctx, "UPDATE remote_operations SET state=?,result=? WHERE id=? AND state='dispatched'", state, raw, o.Task.ID); e != nil {
					return e
				}
			}
		}
	}
	var next *RemoteOperation
	for _, g := range ack.Assignments {
		o, e := scanRemoteOperation(tx.QueryRowContext(ctx, "SELECT "+operationColumns+" FROM remote_operations WHERE assignment_id=? AND assignment_revision=? AND state='queued' ORDER BY created_at,id LIMIT 1", g.ID, g.Revision))
		if errors.Is(e, ErrNotFound) {
			continue
		}
		if e != nil {
			return e
		}
		if !g.Allows(o.Task.Method) {
			return remoteagent.ErrInvalid
		}
		if next == nil || o.CreatedAt < next.CreatedAt || o.CreatedAt == next.CreatedAt && o.Task.ID < next.Task.ID {
			v := o
			next = &v
		}
	}
	if next != nil {
		if _, e = tx.ExecContext(ctx, "UPDATE remote_operations SET state='dispatched' WHERE id=? AND state='queued'", next.Task.ID); e != nil {
			return e
		}
		ack.Task = &next.Task
	}
	return nil
}
