package store

import (
	"context"
	"database/sql"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

func migrateGitConfiguration(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range []string{
		"CREATE TABLE git_repositories (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL)",
		"CREATE TABLE git_repository_revisions (repository_id TEXT NOT NULL REFERENCES git_repositories(id), revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL, credential_id TEXT REFERENCES vault_entries(id), PRIMARY KEY(repository_id,revision))",
		"CREATE TABLE git_credential_grants (repository_id TEXT NOT NULL, repository_revision INTEGER NOT NULL, record_id TEXT NOT NULL REFERENCES vault_entries(id), record_version INTEGER NOT NULL, PRIMARY KEY(repository_id,repository_revision), FOREIGN KEY(repository_id,repository_revision) REFERENCES git_repository_revisions(repository_id,revision))",
		"CREATE TABLE git_snapshots (id TEXT PRIMARY KEY, repository_id TEXT NOT NULL, repository_revision INTEGER NOT NULL, commit_sha TEXT NOT NULL, tree_sha TEXT NOT NULL, created_at INTEGER NOT NULL, file_count INTEGER NOT NULL, definition BLOB NOT NULL, FOREIGN KEY(repository_id,repository_revision) REFERENCES git_repository_revisions(repository_id,revision))",
		"CREATE INDEX git_snapshots_repository ON git_snapshots(repository_id,id)",
		"CREATE TABLE git_sync_status (repository_id TEXT PRIMARY KEY REFERENCES git_repositories(id), repository_revision INTEGER NOT NULL, last_attempt INTEGER NOT NULL, last_success INTEGER NOT NULL DEFAULT 0, latest_snapshot TEXT REFERENCES git_snapshots(id), state TEXT NOT NULL)",
		"CREATE TABLE git_blueprint_imports (blueprint_id TEXT NOT NULL, blueprint_revision INTEGER NOT NULL, snapshot_id TEXT NOT NULL REFERENCES git_snapshots(id), path TEXT NOT NULL, PRIMARY KEY(blueprint_id,blueprint_revision), FOREIGN KEY(blueprint_id,blueprint_revision) REFERENCES blueprint_revisions(blueprint_id,revision))",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (22,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=22",
	} {
		if _, e := tx.ExecContext(ctx, stmt); e != nil {
			return e
		}
	}
	for _, role := range security.Roles() {
		for _, p := range role.Permissions {
			if p != security.GitRead && p != security.GitWrite && p != security.GitTrustWrite {
				continue
			}
			if _, e := tx.ExecContext(ctx, "INSERT INTO permissions(role_id,permission) VALUES(?,?) ON CONFLICT(role_id,permission) DO NOTHING", role.ID, p); e != nil {
				return e
			}
		}
	}
	return nil
}
