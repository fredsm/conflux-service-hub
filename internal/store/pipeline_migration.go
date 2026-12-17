package store

import (
	"context"
	"database/sql"
)

// Schema 12 is additive. Legacy opaque pipeline resources are preserved and
// never silently promoted to executable definitions.
func migratePipelines(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range []string{
		"CREATE TABLE pipeline_heads (id TEXT PRIMARY KEY, latest_revision INTEGER NOT NULL CHECK(latest_revision>0))",
		"CREATE TABLE pipeline_revisions (id TEXT NOT NULL REFERENCES pipeline_heads(id), revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL, PRIMARY KEY(id,revision))",
		"CREATE TABLE pipeline_drafts (id TEXT PRIMARY KEY, base_revision INTEGER NOT NULL CHECK(base_revision>=0), definition BLOB NOT NULL)",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (12,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=12",
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
