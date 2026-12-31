package store

import (
	"context"
	"database/sql"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

func migrateHumanSecurity(ctx context.Context, tx *sql.Tx) error {
	// Schema 4 could not issue network sessions. Invalidate any experimental
	// sessions rather than accepting tokens without idle and reauth metadata.
	for _, stmt := range []string{
		"ALTER TABLE users ADD COLUMN last_login INTEGER",
		"ALTER TABLE users ADD COLUMN failed_logins INTEGER NOT NULL DEFAULT 0",
		"DROP TABLE sessions",
		"CREATE TABLE sessions (token_hash BLOB PRIMARY KEY NOT NULL, user_id TEXT NOT NULL REFERENCES users(id), expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, id TEXT NOT NULL UNIQUE, last_seen INTEGER NOT NULL, authenticated_at INTEGER NOT NULL)",
		"CREATE INDEX sessions_user ON sessions(user_id)",
		"CREATE UNIQUE INDEX user_single_role ON user_roles(user_id)",
		"CREATE INDEX sessions_expiry ON sessions(expires_at)",
		"CREATE INDEX audit_time ON audit_events(occurred_at)",
		"DELETE FROM permissions",
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil { return err }
	}
	for _, role := range security.Roles() {
		if _, err := tx.ExecContext(ctx, "INSERT INTO roles(id,name) VALUES (?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name", role.ID, role.Name); err != nil { return err }
		for _, p := range role.Permissions {
			if p == security.CAWrite || p == security.CertificateIssue { continue } // introduced at schemas 28/29
			if _, err := tx.ExecContext(ctx, "INSERT INTO permissions(role_id,permission) VALUES (?,?)", role.ID, p); err != nil { return err }
		}
	}
	for _, stmt := range []string{
		"INSERT INTO schema_migrations(version,applied_at) VALUES (5,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=5",
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil { return err }
	}
	return nil
}
