package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/gitconfig"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
)

type GitFileInfo struct {
	Path        string `json:"path"`
	BlobSHA     string `json:"blob_sha"`
	SHA256      string `json:"sha256"`
	BlueprintID string `json:"blueprint_id"`
	Size        int    `json:"size"`
}
type GitSnapshotView struct {
	GitSnapshotInfo
	Files []GitFileInfo `json:"files"`
}
type GitBlueprintSource struct {
	SnapshotID         string `json:"snapshot_id"`
	RepositoryID       string `json:"repository_id"`
	RepositoryRevision uint64 `json:"repository_revision"`
	Commit             string `json:"commit"`
	Path               string `json:"path"`
}

func scanGitInfo(row interface{ Scan(...any) error }) (GitSnapshotInfo, error) {
	var r GitSnapshotInfo
	e := row.Scan(&r.ID, &r.RepositoryID, &r.RepositoryRevision, &r.Commit, &r.Tree, &r.CreatedAt, &r.FileCount)
	if errors.Is(e, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, e
}

const gitSnapshotFields = "id,repository_id,repository_revision,commit_sha,tree_sha,created_at,file_count"

func (s *Store) ListGitSnapshots(ctx context.Context, id, after string, limit int) ([]GitSnapshotInfo, error) {
	rows, e := s.db.QueryContext(ctx, "SELECT "+gitSnapshotFields+" FROM git_snapshots WHERE repository_id=? AND id>? ORDER BY id LIMIT ?", id, after, boundedLimit(limit))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []GitSnapshotInfo{}
	for rows.Next() {
		r, e := scanGitInfo(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func getGitSnapshot(ctx context.Context, q queryer, repo, id string) (GitSnapshotInfo, gitconfig.Snapshot, error) {
	var info GitSnapshotInfo
	var p gitconfig.Snapshot
	var raw []byte
	if !software.ValidDigest(id) {
		return info, p, gitconfig.ErrInvalid
	}
	e := q.QueryRowContext(ctx, "SELECT "+gitSnapshotFields+",definition FROM git_snapshots WHERE repository_id=? AND id=?", repo, id).Scan(&info.ID, &info.RepositoryID, &info.RepositoryRevision, &info.Commit, &info.Tree, &info.CreatedAt, &info.FileCount, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return info, p, ErrNotFound
	}
	if e != nil {
		return info, p, e
	}
	if len(raw) > gitconfig.MaxSnapshotBytes || json.Unmarshal(raw, &p) != nil || p.ID != id || p.RepositoryID != repo || p.RepositoryRevision != info.RepositoryRevision || p.Commit != info.Commit || p.Tree != info.Tree || len(p.Files) != info.FileCount || p.Seal() != nil || p.ID != id {
		return info, gitconfig.Snapshot{}, gitconfig.ErrInvalid
	}
	return info, p, nil
}

func (s *Store) GitSnapshot(ctx context.Context, repo, id string) (GitSnapshotView, error) {
	info, p, e := getGitSnapshot(ctx, s.db, repo, id)
	if e != nil {
		return GitSnapshotView{}, e
	}
	out := GitSnapshotView{GitSnapshotInfo: info, Files: []GitFileInfo{}}
	for _, f := range p.Files {
		out.Files = append(out.Files, GitFileInfo{Path: f.Path, BlobSHA: f.BlobSHA, SHA256: f.SHA256, BlueprintID: f.BlueprintID, Size: len(f.Content)})
	}
	return out, nil
}

func gitFile(ctx context.Context, q queryer, repo, id, path string) (blueprint.Definition, GitBlueprintSource, error) {
	var d blueprint.Definition
	var src GitBlueprintSource
	if path == "" || len(path) > 512 {
		return d, src, gitconfig.ErrInvalid
	}
	info, p, e := getGitSnapshot(ctx, q, repo, id)
	if e != nil {
		return d, src, e
	}
	for _, f := range p.Files {
		if f.Path == path {
			d, e = f.Definition()
			return d, GitBlueprintSource{SnapshotID: id, RepositoryID: repo, RepositoryRevision: info.RepositoryRevision, Commit: info.Commit, Path: path}, e
		}
	}
	return d, src, ErrNotFound
}

func (s *Store) GitBlueprintFile(ctx context.Context, repo, id, path string) (blueprint.Definition, GitBlueprintSource, error) {
	return gitFile(ctx, s.db, repo, id, path)
}

// Explicit import produces a normal local Blueprint revision with immutable
// provenance. It never changes a deployment or grants Git ownership.
func (s *Store) ImportGitBlueprint(ctx context.Context, a SessionActor, repo, id, path string, expected uint64, now time.Time) (BlueprintRecord, error) {
	var out BlueprintRecord
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if _, e = requireActor(ctx, tx, a, security.GitRead, true, now); e != nil {
		return out, e
	}
	if _, e = requireActor(ctx, tx, a, security.BlueprintWrite, true, now); e != nil {
		return out, e
	}
	d, _, e := gitFile(ctx, tx, repo, id, path)
	if e != nil {
		return out, e
	}
	out, e = putBlueprintTx(ctx, tx, d, expected)
	if e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO git_blueprint_imports(blueprint_id,blueprint_revision,snapshot_id,path) VALUES(?,?,?,?)", d.ID, out.Revision, id, path); e != nil {
		return BlueprintRecord{}, e
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "git.blueprint.import", d.ID, "success"); e != nil {
		return BlueprintRecord{}, e
	}
	if e = tx.Commit(); e != nil {
		return BlueprintRecord{}, e
	}
	return out, nil
}

func (s *Store) GitBlueprintProvenance(ctx context.Context, id string, rev uint64) (GitBlueprintSource, error) {
	var out GitBlueprintSource
	e := s.db.QueryRowContext(ctx, "SELECT i.snapshot_id,s.repository_id,s.repository_revision,s.commit_sha,i.path FROM git_blueprint_imports i JOIN git_snapshots s ON s.id=i.snapshot_id WHERE i.blueprint_id=? AND i.blueprint_revision=?", id, rev).Scan(&out.SnapshotID, &out.RepositoryID, &out.RepositoryRevision, &out.Commit, &out.Path)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrNotFound
	}
	return out, e
}
