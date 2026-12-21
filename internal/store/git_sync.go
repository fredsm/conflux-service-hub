package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/gitconfig"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

const gitCooldown = 30 * time.Second
const gitTimeout = 45 * time.Second
const maxGitInventoryBytes = 128 << 20

type GitSyncStatus struct {
	RepositoryID       string `json:"repository_id"`
	RepositoryRevision uint64 `json:"repository_revision"`
	LastAttempt        int64  `json:"last_attempt"`
	LastSuccess        int64  `json:"last_success"`
	LatestSnapshot     string `json:"latest_snapshot,omitempty"`
	State              string `json:"state"`
}

type GitSnapshotInfo struct {
	ID                 string `json:"id"`
	RepositoryID       string `json:"repository_id"`
	RepositoryRevision uint64 `json:"repository_revision"`
	Commit             string `json:"commit"`
	Tree               string `json:"tree"`
	CreatedAt          int64  `json:"created_at"`
	FileCount          int    `json:"file_count"`
}

func gitScope(ctx context.Context, tx *sql.Tx, a SessionActor, id string, rev uint64, now time.Time) (GitRepositoryRecord, error) {
	var out GitRepositoryRecord
	if rev == 0 {
		return out, gitconfig.ErrInvalid
	}
	if _, e := requireActor(ctx, tx, a, security.GitWrite, true, now); e != nil {
		return out, e
	}
	r, e := gitRepository(ctx, tx, id, 0)
	if e != nil {
		return out, e
	}
	if !r.Definition.Enabled || r.Revision != rev {
		return out, ErrConflict
	}
	if p := r.Definition.Credential; p != nil {
		if e = checkSoftwarePin(ctx, tx, p, "api-token", now); e != nil {
			return out, e
		}
		var yes bool
		if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM git_credential_grants WHERE repository_id=? AND repository_revision=? AND record_id=? AND record_version=?)", id, rev, p.RecordID, p.Version).Scan(&yes); e != nil {
			return out, e
		}
		if !yes {
			return out, ErrDenied
		}
	}
	return r, nil
}

func readGitStatus(ctx context.Context, q queryer, id string) (GitSyncStatus, error) {
	var out GitSyncStatus
	var snapshot sql.NullString
	e := q.QueryRowContext(ctx, "SELECT repository_id,repository_revision,last_attempt,last_success,latest_snapshot,state FROM git_sync_status WHERE repository_id=?", id).Scan(&out.RepositoryID, &out.RepositoryRevision, &out.LastAttempt, &out.LastSuccess, &snapshot, &out.State)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrNotFound
	}
	out.LatestSnapshot = snapshot.String
	return out, e
}

func (s *Store) GitStatus(ctx context.Context, id string) (GitSyncStatus, error) {
	r, e := s.GitRepository(ctx, id, 0)
	if e != nil {
		return GitSyncStatus{}, e
	}
	out, e := readGitStatus(ctx, s.db, id)
	if errors.Is(e, ErrNotFound) {
		return GitSyncStatus{RepositoryID: id, RepositoryRevision: r.Revision, State: "never-refreshed"}, nil
	}
	return out, e
}

func (s *Store) beginGitRefresh(ctx context.Context, a SessionActor, id string, rev uint64, now time.Time) (GitRepositoryRecord, error) {
	var out GitRepositoryRecord
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, e := gitScope(ctx, tx, a, id, rev, now)
	if e != nil {
		return out, e
	}
	status, e := readGitStatus(ctx, tx, id)
	if e == nil && now.Unix()-status.LastAttempt < int64(gitCooldown/time.Second) {
		return out, gitconfig.ErrBusy
	}
	if e != nil && !errors.Is(e, ErrNotFound) {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO git_sync_status(repository_id,repository_revision,last_attempt,state) VALUES(?,?,?,'requested') ON CONFLICT(repository_id) DO UPDATE SET repository_revision=excluded.repository_revision,last_attempt=excluded.last_attempt,state='requested'", id, rev, now.Unix()); e != nil {
		return out, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "git.refresh.request", id, "success"); e != nil {
		return out, e
	}
	return r, tx.Commit()
}

// gitToken is only reachable through the scoped Git fetch callback; no
// token or reusable credential-bearing client is exposed via management.
func (s *Store) gitToken(ctx context.Context, v *Vault, a SessionActor, id string, rev uint64, now time.Time) (gitconfig.Repository, []byte, error) {
	var out gitconfig.Repository
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, nil, e
	}
	defer tx.Rollback()
	r, e := gitScope(ctx, tx, a, id, rev, now)
	if e != nil {
		return out, nil, e
	}
	out = r.Definition
	p := out.Credential
	if p == nil {
		return out, nil, tx.Commit()
	}
	if v == nil || v.s != s {
		return out, nil, ErrDenied
	}
	meta, e := getVault(ctx, tx, p.RecordID)
	if e != nil {
		return out, nil, e
	}
	var kv int64
	var nonce, ct, fp []byte
	if e = tx.QueryRowContext(ctx, "SELECT r.key_version,r.nonce,r.ciphertext,k.fingerprint FROM vault_records r JOIN vault_keys k ON k.version=r.key_version WHERE r.id=? AND r.version=?", meta.ID, meta.Version).Scan(&kv, &nonce, &ct, &fp); e != nil {
		return out, nil, vault.ErrKey
	}
	key, e := v.keys.Load(kv, fp)
	if e != nil {
		return out, nil, e
	}
	defer clear(key)
	secret, e := vault.Open(key, meta.ID, meta.Type, meta.Version, kv, nonce, ct)
	if e != nil {
		return out, nil, e
	}
	defer clear(secret)
	var token string
	if json.Unmarshal(secret, &token) != nil || len(token) > 8192 || !bearerToken.MatchString(token) {
		return out, nil, ErrVaultInvalid
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "git.credential.use", id, "success"); e != nil {
		return out, nil, e
	}
	if e = tx.Commit(); e != nil {
		return out, nil, e
	}
	return out, []byte(token), nil
}

type gitFetch func(context.Context, string, string, []byte) ([]byte, error)

func (s *Store) RefreshGit(ctx context.Context, v *Vault, a SessionActor, id string, rev uint64, clock func() time.Time) (GitSnapshotInfo, error) {
	return s.refreshGit(ctx, v, a, id, rev, clock, software.FetchGitHubConfiguration)
}

func (s *Store) refreshGit(ctx context.Context, v *Vault, a SessionActor, id string, rev uint64, clock func() time.Time, fetch gitFetch) (GitSnapshotInfo, error) {
	var empty GitSnapshotInfo
	if !software.ValidID(id) || rev == 0 || clock == nil || fetch == nil {
		return empty, gitconfig.ErrInvalid
	}
	// Share the existing bounded provider-discovery admission budget, using a
	// namespace not valid as a software ID.
	key := "git:" + id
	if !s.reserveDiscovery(key) {
		return empty, gitconfig.ErrBusy
	}
	defer s.releaseDiscovery(key)
	ctx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	start := clock()
	r, e := s.beginGitRefresh(ctx, a, id, rev, start)
	if e != nil {
		return empty, e
	}
	snapshot, e := gitconfig.Discover(ctx, r.Definition, rev, func(c context.Context, path string) ([]byte, error) {
		reg, token, e := s.gitToken(c, v, a, id, rev, clock())
		if e != nil {
			return nil, e
		}
		defer clear(token)
		raw, e := fetch(c, reg.Repository, path, token)
		if e != nil {
			return nil, gitconfig.ErrProvider
		}
		return raw, nil
	})
	if e == nil {
		var info GitSnapshotInfo
		info, e = s.persistGitSnapshot(ctx, a, r, snapshot, clock())
		if e == nil {
			return info, nil
		}
	}
	// Preserve the last good snapshot; record only a stable categorical failure.
	state := "failed"
	if errors.Is(e, gitconfig.ErrInvalid) || errors.Is(e, gitconfig.ErrLimit) {
		state = "invalid-source"
	}
	if errors.Is(e, ErrConflict) || errors.Is(e, ErrDenied) || errors.Is(e, ErrReauthenticate) {
		state = "authorization-changed"
	}
	failureCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	_, _ = s.db.ExecContext(failureCtx, "UPDATE git_sync_status SET state=? WHERE repository_id=? AND repository_revision=? AND last_attempt=? AND state='requested'", state, id, rev, start.Unix())
	return empty, e
}

func (s *Store) persistGitSnapshot(ctx context.Context, a SessionActor, r GitRepositoryRecord, p gitconfig.Snapshot, now time.Time) (GitSnapshotInfo, error) {
	var out GitSnapshotInfo
	if p.RepositoryID != r.Definition.ID || p.RepositoryRevision != r.Revision || p.ID == "" {
		return out, gitconfig.ErrInvalid
	}
	token := p.ID
	if p.Seal() != nil || p.ID != token {
		return out, gitconfig.ErrInvalid
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > gitconfig.MaxSnapshotBytes {
		return out, gitconfig.ErrLimit
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if _, e = gitScope(ctx, tx, a, r.Definition.ID, r.Revision, now); e != nil {
		return out, e
	}
	var old []byte
	var created int64
	e = tx.QueryRowContext(ctx, "SELECT definition,created_at FROM git_snapshots WHERE id=?", p.ID).Scan(&old, &created)
	if errors.Is(e, sql.ErrNoRows) {
		var n int
		var size int64
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM git_snapshots WHERE repository_id=?", p.RepositoryID).Scan(&n); e != nil {
			return out, e
		}
		if e = tx.QueryRowContext(ctx, "SELECT COALESCE(sum(length(definition)),0) FROM git_snapshots").Scan(&size); e != nil {
			return out, e
		}
		if n >= gitconfig.MaxSnapshots || size+int64(len(raw)) > maxGitInventoryBytes {
			return out, gitconfig.ErrLimit
		}
		created = now.Unix()
		_, e = tx.ExecContext(ctx, "INSERT INTO git_snapshots(id,repository_id,repository_revision,commit_sha,tree_sha,created_at,file_count,definition) VALUES(?,?,?,?,?,?,?,?)", p.ID, p.RepositoryID, p.RepositoryRevision, p.Commit, p.Tree, created, len(p.Files), raw)
	} else if e == nil && string(old) != string(raw) {
		return out, ErrConflict
	}
	if e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE git_sync_status SET latest_snapshot=?,last_success=?,state='succeeded' WHERE repository_id=? AND repository_revision=?", p.ID, now.Unix(), p.RepositoryID, p.RepositoryRevision); e != nil {
		return out, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "git.refresh.complete", p.RepositoryID, "success"); e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		return out, e
	}
	return GitSnapshotInfo{ID: p.ID, RepositoryID: p.RepositoryID, RepositoryRevision: p.RepositoryRevision, Commit: p.Commit, Tree: p.Tree, CreatedAt: created, FileCount: len(p.Files)}, nil
}
