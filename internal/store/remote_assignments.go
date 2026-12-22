package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/remoteagent"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

const maxRemoteAssignments = 128
const maxRemoteAssignmentRevisions = 128

type RemoteAssignment struct {
	ID           string `json:"id"`
	NodeID       string `json:"node_id"`
	NodeRevision uint64 `json:"node_revision"`
	Fingerprint  string `json:"fingerprint"`
	FluxID       string `json:"flux_id"`
	FluxRevision uint64 `json:"flux_revision"`
	Enabled      bool   `json:"enabled"`
}

func (a RemoteAssignment) validate() error {
	if !topology.ValidID(a.ID) || !remoteagent.NodeIDValid(a.NodeID) || a.NodeRevision == 0 || a.NodeRevision > topology.MaxRevisions || !validFingerprint(a.Fingerprint) || !topology.ValidID(a.FluxID) || a.FluxRevision == 0 || a.FluxRevision >= 1<<63 {
		return remoteagent.ErrInvalid
	}
	return nil
}

type RemoteAssignmentRecord struct {
	Definition RemoteAssignment `json:"definition"`
	Revision   uint64           `json:"revision"`
	State      string           `json:"state,omitempty"`
}

const assignmentColumns = "id,revision,node_id,enabled,definition"

func scanRemoteAssignment(row interface{ Scan(...any) error }) (RemoteAssignmentRecord, error) {
	var r RemoteAssignmentRecord
	var raw []byte
	var id, node string
	var enabled bool
	e := row.Scan(&id, &r.Revision, &node, &enabled, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if e != nil {
		return r, e
	}
	if len(raw) > 4096 || json.Unmarshal(raw, &r.Definition) != nil || r.Definition.validate() != nil || r.Definition.ID != id || r.Definition.NodeID != node || r.Definition.Enabled != enabled || r.Revision == 0 || r.Revision > maxRemoteAssignmentRevisions {
		return RemoteAssignmentRecord{}, remoteagent.ErrInvalid
	}
	return r, nil
}
func remoteAssignment(ctx context.Context, tx *sql.Tx, id string) (RemoteAssignmentRecord, error) {
	return scanRemoteAssignment(tx.QueryRowContext(ctx, "SELECT "+assignmentColumns+" FROM remote_assignments WHERE id=?", id))
}

// Keep the node-scoped heartbeat on the existing remote_assignments_node
// index. An optional-filter OR prevents SQLite from seeking by node_id.
const remoteAssignmentListAll = "SELECT " + assignmentColumns + " FROM remote_assignments ORDER BY id LIMIT ?"
const remoteAssignmentListNode = "SELECT " + assignmentColumns + " FROM remote_assignments WHERE node_id=? ORDER BY id LIMIT ?"

func remoteAssignmentRows(ctx context.Context, tx *sql.Tx, node string) ([]RemoteAssignmentRecord, error) {
	query, args := remoteAssignmentListAll, []any{maxRemoteAssignments + 1}
	if node != "" {
		query, args = remoteAssignmentListNode, []any{node, maxRemoteAssignments + 1}
	}
	rows, e := tx.QueryContext(ctx, query, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []RemoteAssignmentRecord{}
	for rows.Next() {
		r, e := scanRemoteAssignment(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	if len(out) > maxRemoteAssignments {
		return nil, remoteagent.ErrInvalid
	}
	return out, rows.Err()
}
func remoteWorkActor(ctx context.Context, tx *sql.Tx, a SessionActor, now time.Time) error {
	if _, e := requireActor(ctx, tx, a, security.RemoteAgentWrite, true, now); e != nil {
		return e
	}
	_, e := requireActor(ctx, tx, a, security.FluxWrite, true, now)
	return e
}
func remoteFenced(e error) bool {
	return errors.Is(e, ErrConflict) || errors.Is(e, ErrNotFound) || errors.Is(e, remoteagent.ErrInvalid)
}

// Validate actual desired Flux revision and node/credential scope every time
// a grant or result crosses the Core boundary. No local route is modified.
func liveRemoteGrant(ctx context.Context, tx *sql.Tx, r RemoteAssignmentRecord, now time.Time, recent bool) (remoteagent.StaticGrant, AgentCredential, error) {
	var g remoteagent.StaticGrant
	var cred AgentCredential
	a := r.Definition
	if !a.Enabled {
		return g, cred, ErrConflict
	}
	n, e := scanTopologyNode(tx.QueryRowContext(ctx, "SELECT id,revision,definition FROM topology_nodes WHERE id=?", a.NodeID))
	if e != nil {
		return g, cred, e
	}
	if !n.Definition.Enabled || n.Revision != a.NodeRevision || !remoteagent.SupportsStatic(n.Definition.ExpectedCapabilities) {
		return g, cred, ErrConflict
	}
	cred, e = scanAgentCredential(tx.QueryRowContext(ctx, "SELECT "+agentCredentialColumns+" FROM remote_agent_credentials WHERE fingerprint=?", a.Fingerprint))
	if e != nil {
		return g, cred, e
	}
	if cred.NodeID != a.NodeID || cred.NodeRevision != a.NodeRevision || cred.RevokedAt != nil || cred.ExpiresAt <= now.Unix()+remoteagent.LeaseSeconds || cred.CreatedAt > now.Unix() {
		return g, cred, ErrConflict
	}
	if recent && (cred.Report == nil || !cred.Report.StaticEnabled() || cred.LastSeen == nil || *cred.LastSeen > now.Unix() || now.Unix()-*cred.LastSeen >= int64(remoteagent.OfflineAfter/time.Second)) {
		return g, cred, ErrConflict
	}
	f, e := topologyFlux(ctx, tx, a.FluxID)
	if e != nil {
		return g, cred, e
	}
	if f.Revision != a.FluxRevision {
		return g, cred, ErrConflict
	}
	g, e = remoteagent.BuildGrant(a.ID, r.Revision, f.Definition, f.Revision)
	return g, cred, e
}
func (s *Store) PutRemoteAssignment(ctx context.Context, a SessionActor, d RemoteAssignment, expected uint64, now time.Time) (RemoteAssignmentRecord, error) {
	var out RemoteAssignmentRecord
	// Reserve the final revision for emergency disablement.
	if d.validate() != nil || expected >= maxRemoteAssignmentRevisions || (d.Enabled && expected == maxRemoteAssignmentRevisions-1) {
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
	old, e := remoteAssignment(ctx, tx, d.ID)
	if errors.Is(e, ErrNotFound) {
		if expected != 0 || !d.Enabled {
			return out, ErrConflict
		}
		var count int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM remote_assignments").Scan(&count); e != nil {
			return out, e
		}
		if count >= maxRemoteAssignments {
			return out, ErrConflict
		}
	} else if e != nil {
		return out, e
	} else {
		if old.Revision != expected || old.Definition.NodeID != d.NodeID || old.Definition.FluxID != d.FluxID {
			return out, ErrConflict
		}
		// Disable is always possible, even when the old source/credential is stale.
		if !d.Enabled {
			want := old.Definition
			want.Enabled = false
			if d != want {
				return out, ErrConflict
			}
		}
	}
	out = RemoteAssignmentRecord{Definition: d, Revision: expected + 1}
	if d.Enabled {
		if _, _, e = liveRemoteGrant(ctx, tx, out, now, true); e != nil {
			return RemoteAssignmentRecord{}, e
		}
		var count int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM remote_assignments WHERE node_id=? AND enabled=1 AND id<>?", d.NodeID, d.ID).Scan(&count); e != nil {
			return out, e
		}
		if count >= remoteagent.MaxAssignments {
			return out, ErrConflict
		}
		// One enabled replica of a Flux per node.
		rows, e := remoteAssignmentRows(ctx, tx, d.NodeID)
		if e != nil {
			return out, e
		}
		for _, r := range rows {
			if r.Definition.ID != d.ID && r.Definition.Enabled && r.Definition.FluxID == d.FluxID {
				return out, ErrConflict
			}
		}
	}
	raw, e := json.Marshal(d)
	if e != nil {
		return out, e
	}
	if expected == 0 {
		_, e = tx.ExecContext(ctx, "INSERT INTO remote_assignments(id,revision,node_id,enabled,definition) VALUES(?,?,?,?,?)", d.ID, out.Revision, d.NodeID, d.Enabled, raw)
	} else {
		_, e = tx.ExecContext(ctx, "UPDATE remote_assignments SET revision=?,enabled=?,definition=? WHERE id=?", out.Revision, d.Enabled, raw, d.ID)
	}
	if e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO remote_assignment_revisions(assignment_id,revision,definition) VALUES(?,?,?)", d.ID, out.Revision, raw); e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE remote_operations SET state='cancelled' WHERE assignment_id=? AND state IN ('queued','dispatched')", d.ID); e != nil {
		return out, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "remote_assignment.put", d.ID, "success"); e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		return RemoteAssignmentRecord{}, e
	}
	return out, nil
}
func (s *Store) RemoteAssignments(ctx context.Context, now time.Time) ([]RemoteAssignmentRecord, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	rows, e := remoteAssignmentRows(ctx, tx, "")
	if e != nil {
		return nil, e
	}
	for i, r := range rows {
		rows[i].State = "disabled"
		if !r.Definition.Enabled {
			continue
		}
		_, cred, e := liveRemoteGrant(ctx, tx, r, now, false)
		if remoteFenced(e) {
			rows[i].State = "fenced"
			continue
		}
		if e != nil {
			return nil, e
		}
		rows[i].State = "awaiting_heartbeat"
		if cred.Report == nil || !cred.Report.StaticEnabled() || cred.LastSeen == nil || *cred.LastSeen > now.Unix() || now.Unix()-*cred.LastSeen >= remoteagent.LeaseSeconds {
			continue
		}
		for _, o := range cred.Report.Observed {
			if o.ID == r.Definition.ID && o.Revision == r.Revision {
				rows[i].State = "observed_ready"
			}
		}
	}
	return rows, nil
}
func (s *Store) RemoteAssignmentRevision(ctx context.Context, id string, rev uint64) (RemoteAssignmentRecord, error) {
	var r RemoteAssignmentRecord
	var raw []byte
	if !topology.ValidID(id) || rev == 0 || rev > maxRemoteAssignmentRevisions {
		return r, remoteagent.ErrInvalid
	}
	e := s.db.QueryRowContext(ctx, "SELECT definition FROM remote_assignment_revisions WHERE assignment_id=? AND revision=?", id, rev).Scan(&raw)
	if errors.Is(e, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if e != nil {
		return r, e
	}
	if json.Unmarshal(raw, &r.Definition) != nil || r.Definition.validate() != nil || r.Definition.ID != id {
		return RemoteAssignmentRecord{}, remoteagent.ErrInvalid
	}
	r.Revision = rev
	return r, nil
}
