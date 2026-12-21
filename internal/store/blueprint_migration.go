package store

import (
	"context"
	"database/sql"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

func migrateBlueprints(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range []string{
		"CREATE TABLE blueprints (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL)",
		"CREATE TABLE blueprint_revisions (blueprint_id TEXT NOT NULL REFERENCES blueprints(id), revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL, PRIMARY KEY(blueprint_id,revision))",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (20,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=20",
	} {
		if _, e := tx.ExecContext(ctx, stmt); e != nil {
			return e
		}
	}
	for _, role := range security.Roles() {
		for _, p := range role.Permissions {
			if p != security.BlueprintRead && p != security.BlueprintWrite {
				continue
			}
			if _, e := tx.ExecContext(ctx, "INSERT INTO permissions(role_id,permission) VALUES (?,?) ON CONFLICT(role_id,permission) DO NOTHING", role.ID, p); e != nil {
				return e
			}
		}
	}
	return nil
}
