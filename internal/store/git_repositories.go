package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/gitconfig"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

type GitRepositoryRecord struct {
	Definition gitconfig.Repository `json:"definition"`
	Revision   uint64               `json:"revision"`
}

func scanGitRepository(row interface{ Scan(...any) error }) (GitRepositoryRecord, error) {
	var out GitRepositoryRecord
	var id string
	var raw []byte
	if e := row.Scan(&id, &out.Revision, &raw); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return out, ErrNotFound
		}
		return out, e
	}
	if len(raw) > 8192 || json.Unmarshal(raw, &out.Definition) != nil || out.Definition.ID != id || out.Definition.Validate() != nil || out.Revision == 0 || out.Revision > gitconfig.MaxRevisions {
		return GitRepositoryRecord{}, gitconfig.ErrInvalid
	}
	return out, nil
}

func gitRepository(ctx context.Context, q queryer, id string, rev uint64) (GitRepositoryRecord, error) {
	if rev == 0 {
		return scanGitRepository(q.QueryRowContext(ctx, "SELECT id,revision,definition FROM git_repositories WHERE id=?", id))
	}
	return scanGitRepository(q.QueryRowContext(ctx, "SELECT repository_id,revision,definition FROM git_repository_revisions WHERE repository_id=? AND revision=?", id, rev))
}

func (s *Store) GitRepository(ctx context.Context, id string, rev uint64) (GitRepositoryRecord, error) {
	return gitRepository(ctx, s.db, id, rev)
}

func (s *Store) ListGitRepositories(ctx context.Context, after string, limit int) ([]GitRepositoryRecord, error) {
	rows, e := s.db.QueryContext(ctx, "SELECT id,revision,definition FROM git_repositories WHERE id>? ORDER BY id LIMIT ?", after, boundedLimit(limit))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []GitRepositoryRecord{}
	for rows.Next() {
		r, e := scanGitRepository(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) PutGitRepository(ctx context.Context, a SessionActor, d gitconfig.Repository, expected uint64, now time.Time) (GitRepositoryRecord, error) {
	var out GitRepositoryRecord
	if d.Validate() != nil {
		return out, gitconfig.ErrInvalid
	}
	if expected >= gitconfig.MaxRevisions {
		return out, ErrConflict
	}
	raw, e := json.Marshal(d)
	if e != nil {
		return out, e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.GitWrite, true, now); e != nil {
		return out, e
	}
	if e = checkSoftwarePin(ctx, tx, d.Credential, "api-token", now); e != nil {
		return out, e
	}
	old, e := gitRepository(ctx, tx, d.ID, 0)
	if errors.Is(e, ErrNotFound) {
		if expected != 0 {
			return out, ErrConflict
		}
		var n int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM git_repositories").Scan(&n); e != nil {
			return out, e
		}
		if n >= gitconfig.MaxRepositories {
			return out, ErrConflict
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO git_repositories(id,revision,definition) VALUES(?,1,?)", d.ID, raw)
	} else if e == nil {
		if expected != old.Revision {
			return out, ErrConflict
		}
		_, e = tx.ExecContext(ctx, "UPDATE git_repositories SET revision=?,definition=? WHERE id=?", expected+1, raw, d.ID)
	}
	if e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO git_repository_revisions(repository_id,revision,definition,credential_id) VALUES(?,?,?,?)", d.ID, expected+1, raw, pinID(d.Credential)); e != nil {
		return out, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "git.repository.put", d.ID, "success"); e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		return out, e
	}
	return GitRepositoryRecord{Definition: d, Revision: expected + 1}, nil
}

// Grant metadata is separate from Flux and Software grants. A repository
// edit or token rotation requires an explicit new revision and grant.
func (s *Store) SetGitCredentialGrant(ctx context.Context, a SessionActor, id string, rev uint64, allow bool, now time.Time) error {
	if rev == 0 {
		return gitconfig.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.GitTrustWrite, true, now); e != nil {
		return e
	}
	if _, e = requireActor(ctx, tx, a, security.VaultWrite, true, now); e != nil {
		return e
	}
	r, e := gitRepository(ctx, tx, id, rev)
	if e != nil {
		return e
	}
	p := r.Definition.Credential
	if p == nil {
		return gitconfig.ErrInvalid
	}
	action := "git.credential.revoke"
	if allow {
		current, err := gitRepository(ctx, tx, id, 0)
		if err != nil {
			return err
		}
		if current.Revision != rev || !current.Definition.Enabled {
			return ErrConflict
		}
		if e = checkSoftwarePin(ctx, tx, p, "api-token", now); e != nil {
			return e
		}
		action = "git.credential.grant"
		_, e = tx.ExecContext(ctx, "INSERT INTO git_credential_grants(repository_id,repository_revision,record_id,record_version) VALUES(?,?,?,?) ON CONFLICT DO NOTHING", id, rev, p.RecordID, p.Version)
	} else {
		_, e = tx.ExecContext(ctx, "DELETE FROM git_credential_grants WHERE repository_id=? AND repository_revision=?", id, rev)
	}
	if e != nil {
		return e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, action, id, "success"); e != nil {
		return e
	}
	return tx.Commit()
}

func (s *Store) GitCredentialGranted(ctx context.Context, id string, rev uint64) (bool, error) {
	var granted bool
	if rev == 0 {
		return false, gitconfig.ErrInvalid
	}
	e := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM git_credential_grants WHERE repository_id=? AND repository_revision=?)", id, rev).Scan(&granted)
	return granted, e
}
