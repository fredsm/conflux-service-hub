package store

import (
	"context"
	"database/sql"
)

func migrateRemoteWork(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		"CREATE TABLE remote_assignments (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0), node_id TEXT NOT NULL REFERENCES topology_nodes(id), enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), definition BLOB NOT NULL)",
		"CREATE INDEX remote_assignments_node ON remote_assignments(node_id,enabled)",
		"CREATE TABLE remote_assignment_revisions (assignment_id TEXT NOT NULL REFERENCES remote_assignments(id), revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL, PRIMARY KEY(assignment_id,revision))",
		"CREATE TABLE remote_operations (id TEXT PRIMARY KEY, assignment_id TEXT NOT NULL, assignment_revision INTEGER NOT NULL, method TEXT NOT NULL, state TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, result BLOB, FOREIGN KEY(assignment_id,assignment_revision) REFERENCES remote_assignment_revisions(assignment_id,revision))",
		"CREATE INDEX remote_operations_assignment ON remote_operations(assignment_id,state,created_at)",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (26,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=26",
	} {
		if _, e := tx.ExecContext(ctx, q); e != nil {
			return e
		}
	}
	return nil
}
