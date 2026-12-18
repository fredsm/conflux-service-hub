package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

type WorkerGroupRecord struct {
	Definition flux.WorkerGroup `json:"definition"`
	Revision   uint64           `json:"revision"`
}

func scanWorkerGroup(row interface{ Scan(...any) error }) (WorkerGroupRecord, error) {
	var out WorkerGroupRecord
	var id string
	var b []byte
	if err := row.Scan(&id, &out.Revision, &b); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return out, ErrNotFound
		}
		return out, err
	}
	if json.Unmarshal(b, &out.Definition) != nil || out.Definition.ID != id || out.Revision == 0 || out.Revision >= 1<<63 || out.Definition.Validate() != nil {
		return WorkerGroupRecord{}, flux.ErrPlacement
	}
	return out, nil
}

func (s *Store) WorkerGroup(ctx context.Context, id string) (WorkerGroupRecord, error) {
	return scanWorkerGroup(s.db.QueryRowContext(ctx, "SELECT id,revision,definition FROM worker_groups WHERE id=?", id))
}
func (s *Store) WorkerGroupRevision(ctx context.Context, id string, rev uint64) (WorkerGroupRecord, error) {
	if rev == 0 || rev >= 1<<63 {
		return WorkerGroupRecord{}, flux.ErrPlacement
	}
	return scanWorkerGroup(s.db.QueryRowContext(ctx, "SELECT group_id,revision,definition FROM worker_group_revisions WHERE group_id=? AND revision=?", id, rev))
}
func (s *Store) ListWorkerGroups(ctx context.Context, after string, limit int) ([]WorkerGroupRecord, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,revision,definition FROM worker_groups WHERE id>? ORDER BY id LIMIT ?", after, boundedLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WorkerGroupRecord{}
	for rows.Next() {
		r, e := scanWorkerGroup(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PutWorkerGroup is a metadata-only administrator operation with optimistic
// concurrency and immutable history. No systemd or process control occurs.
func (s *Store) PutWorkerGroup(ctx context.Context, a SessionActor, g flux.WorkerGroup, expected uint64, now time.Time) (WorkerGroupRecord, error) {
	var out WorkerGroupRecord
	if g.Validate() != nil {
		return out, flux.ErrPlacement
	}
	if expected >= 1<<63-1 {
		return out, ErrConflict
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.SystemWrite, true, now); e != nil {
		return out, e
	}
	old, e := scanWorkerGroup(tx.QueryRowContext(ctx, "SELECT id,revision,definition FROM worker_groups WHERE id=?", g.ID))
	if errors.Is(e, ErrNotFound) {
		if expected != 0 {
			return out, ErrConflict
		}
		var count int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM worker_groups").Scan(&count); e != nil {
			return out, e
		}
		if count >= flux.MaxWorkerGroups {
			return out, flux.ErrPlacement
		}
	} else if e != nil {
		return out, e
	} else if old.Revision != expected {
		return out, ErrConflict
	}
	raw, e := json.Marshal(g)
	if e != nil {
		return out, e
	}
	rev := expected + 1
	if expected == 0 {
		_, e = tx.ExecContext(ctx, "INSERT INTO worker_groups(id,revision,definition) VALUES(?,?,?)", g.ID, rev, raw)
	} else {
		_, e = tx.ExecContext(ctx, "UPDATE worker_groups SET revision=?,definition=? WHERE id=?", rev, raw, g.ID)
	}
	if e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO worker_group_revisions(group_id,revision,definition) VALUES(?,?,?)", g.ID, rev, raw); e != nil {
		return out, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "worker_group.put", g.ID, "success"); e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		return out, e
	}
	return WorkerGroupRecord{Definition: g, Revision: rev}, nil
}

// Worker draft assignments must pin the current group revision. Existing
// stale drafts remain readable; a changed group must be explicitly repinned.
func validateDraftPlacement(ctx context.Context, tx *sql.Tx, d flux.Definition) (flux.Definition, error) {
	metadata, e := flux.DraftSettingsDefinition(d)
	if e != nil {
		return metadata, e
	}
	if d.Runtime == flux.SharedWorker {
		g, e := scanWorkerGroup(tx.QueryRowContext(ctx, "SELECT id,revision,definition FROM worker_groups WHERE id=?", d.WorkerGroup))
		if errors.Is(e, ErrNotFound) {
			return metadata, flux.ErrPlacement
		}
		if e != nil {
			return metadata, e
		}
		if g.Revision != d.WorkerGroupRevision {
			return metadata, ErrConflict
		}
	}
	return metadata, nil
}
