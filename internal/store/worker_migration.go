package store

import (
	"context"
	"database/sql"
)

// Schema 16 adds metadata only. Existing serialized Flux definitions, history,
// draft tokens and all other tables are deliberately left untouched.
func migrateWorkerGroups(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range []string{
		"CREATE TABLE worker_groups (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL)",
		"CREATE TABLE worker_group_revisions (group_id TEXT NOT NULL REFERENCES worker_groups(id), revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL, PRIMARY KEY(group_id,revision))",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (16,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=16",
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
