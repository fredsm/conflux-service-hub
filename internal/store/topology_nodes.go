package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

func scanTopologyNode(row interface{ Scan(...any) error }) (topology.NodeRecord, error) {
	var out topology.NodeRecord
	var id string
	var raw []byte
	e := row.Scan(&id, &out.Revision, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrNotFound
	}
	if e != nil {
		return out, e
	}
	if len(raw) > 32<<10 || json.Unmarshal(raw, &out.Definition) != nil || out.Definition.ID != id || out.Definition.Validate() != nil || out.Revision == 0 || out.Revision > topology.MaxRevisions {
		return topology.NodeRecord{}, topology.ErrInvalid
	}
	return out, nil
}
func listTopologyNodes(ctx context.Context, tx *sql.Tx) ([]topology.NodeRecord, string, error) {
	var identity string
	if e := tx.QueryRowContext(ctx, "SELECT identity FROM topology_core_identity WHERE singleton=1").Scan(&identity); e != nil {
		return nil, "", e
	}
	if decoded, e := hex.DecodeString(identity); e != nil || len(decoded) != 16 {
		return nil, "", topology.ErrInvalid
	}
	rows, e := tx.QueryContext(ctx, "SELECT id,revision,definition FROM topology_nodes ORDER BY id LIMIT ?", topology.MaxNodes+1)
	if e != nil {
		return nil, "", e
	}
	defer rows.Close()
	out := []topology.NodeRecord{}
	local := false
	for rows.Next() {
		n, e := scanTopologyNode(rows)
		if e != nil {
			return nil, "", e
		}
		out = append(out, n)
		local = local || n.Definition.ID == topology.LocalID
	}
	if e = rows.Err(); e != nil {
		return nil, "", e
	}
	if !local || len(out) > topology.MaxNodes {
		return nil, "", topology.ErrInvalid
	}
	return out, identity, nil
}
func (s *Store) TopologyNodes(ctx context.Context) ([]topology.NodeRecord, string, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, "", e
	}
	defer tx.Rollback()
	return listTopologyNodes(ctx, tx)
}
func (s *Store) TopologyNodeRevision(ctx context.Context, id string, rev uint64) (topology.NodeRecord, error) {
	if !topology.ValidID(id) || rev == 0 || rev > topology.MaxRevisions {
		return topology.NodeRecord{}, topology.ErrInvalid
	}
	return scanTopologyNode(s.db.QueryRowContext(ctx, "SELECT node_id,revision,definition FROM topology_node_revisions WHERE node_id=? AND revision=?", id, rev))
}
func (s *Store) PutTopologyNode(ctx context.Context, a SessionActor, n topology.Node, expected uint64, now time.Time) (topology.NodeRecord, error) {
	var out topology.NodeRecord
	if n.Validate() != nil || expected >= topology.MaxRevisions {
		return out, topology.ErrInvalid
	}
	n.ExpectedCapabilities = append([]topology.Capability(nil), n.ExpectedCapabilities...)
	sort.Slice(n.ExpectedCapabilities, func(i, j int) bool {
		a, b := n.ExpectedCapabilities[i], n.ExpectedCapabilities[j]
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.Runtime < b.Runtime
	})
	raw, e := json.Marshal(n)
	if e != nil || len(raw) > 32<<10 {
		return out, topology.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.TopologyWrite, true, now); e != nil {
		return out, e
	}
	old, e := scanTopologyNode(tx.QueryRowContext(ctx, "SELECT id,revision,definition FROM topology_nodes WHERE id=?", n.ID))
	if errors.Is(e, ErrNotFound) {
		if expected != 0 || n.ID == topology.LocalID {
			return out, ErrConflict
		}
		var count int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM topology_nodes").Scan(&count); e != nil {
			return out, e
		}
		if count >= topology.MaxNodes {
			return out, ErrConflict
		}
	} else if e != nil {
		return out, e
	} else if old.Revision != expected {
		return out, ErrConflict
	}
	rev := expected + 1
	if expected == 0 {
		_, e = tx.ExecContext(ctx, "INSERT INTO topology_nodes(id,revision,definition) VALUES(?,?,?)", n.ID, rev, raw)
	} else {
		_, e = tx.ExecContext(ctx, "UPDATE topology_nodes SET revision=?,definition=? WHERE id=?", rev, raw, n.ID)
	}
	if e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO topology_node_revisions(node_id,revision,definition) VALUES(?,?,?)", n.ID, rev, raw); e != nil {
		return out, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "topology.node.put", n.ID, "success"); e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		return out, e
	}
	return topology.NodeRecord{Definition: n, Revision: rev}, nil
}

// Trusted in-process data only. Expected remote capabilities never become
// reported ones and no HTTP request can supply this local snapshot.
func topologyViews(records []topology.NodeRecord, identity string, local []topology.Capability, available bool) []topology.NodeView {
	out := make([]topology.NodeView, 0, len(records))
	for _, n := range records {
		v := topology.NodeView{NodeRecord: n, State: "unenrolled", Capabilities: []topology.Capability{}}
		if n.Definition.ID == topology.LocalID {
			v.CoreIdentity = identity
			v.State = "unavailable"
			if available {
				v.State = "local"
				v.Capabilities = append(v.Capabilities, local...)
			}
		} else if !n.Definition.Enabled {
			v.State = "disabled"
		}
		out = append(out, v)
	}
	return out
}
func (s *Store) TopologyViews(ctx context.Context, local []topology.Capability, available bool) ([]topology.NodeView, error) {
	records, identity, e := s.TopologyNodes(ctx)
	if e != nil {
		return nil, e
	}
	return topologyViews(records, identity, local, available), nil
}
