package store

import (
	"context"
	"database/sql"
)

func migrateReconciliation(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range []string{
		"CREATE TABLE blueprint_reconciliation_receipts (token TEXT PRIMARY KEY, deployment_id TEXT NOT NULL, revision INTEGER NOT NULL, request_digest TEXT NOT NULL, FOREIGN KEY(deployment_id,revision) REFERENCES blueprint_deployment_revisions(deployment_id,revision), UNIQUE(deployment_id,revision))",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (23,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=23",
	} {
		if _, e := tx.ExecContext(ctx, stmt); e != nil {
			return e
		}
	}
	return nil
}
