package store

import (
	"context"
	"database/sql"
)

// Keep pre-27 authorization records as inert historical data. Do not
// automatically broaden credentials by importing their old scoped grants.
func migratePolicyLibrary(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range []string{
		"CREATE TABLE policy_library (id TEXT PRIMARY KEY NOT NULL, definition BLOB NOT NULL, revision INTEGER NOT NULL CHECK(revision>0), enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), updated_at INTEGER NOT NULL)",
		"CREATE TABLE client_policy_assignments (client_id TEXT NOT NULL REFERENCES client_identities(id), policy_id TEXT NOT NULL REFERENCES policy_library(id), PRIMARY KEY(client_id,policy_id))",
		"CREATE INDEX policy_assignment_reverse ON client_policy_assignments(policy_id,client_id)",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (27,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=27",
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
