package store

import (
	"context"
	"database/sql"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

func migrateConnectivity(ctx context.Context, tx *sql.Tx) error {
	// Keep the schema-3 resource namespace and all legacy definitions intact.
	// The sidecar identifies only definitions admitted by the typed registry.
	for _, stmt := range []string{
		"CREATE TABLE connectivity_managed (id TEXT PRIMARY KEY NOT NULL, revision INTEGER NOT NULL CHECK(revision>0), retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0,1)))",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (8,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=8",
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil { return err }
	}
	// Fresh databases may have these permissions from migration 5; upgrades
	// from Stage 3 gain only these two new explicitly assigned permissions.
	for _, role := range security.Roles() {
		for _, p := range role.Permissions {
			if p != security.ConnectivityRead && p != security.ConnectivityWrite { continue }
			if _, err := tx.ExecContext(ctx, "INSERT INTO permissions(role_id,permission) VALUES (?,?) ON CONFLICT(role_id,permission) DO NOTHING", role.ID, p); err != nil { return err }
		}
	}
	return nil
}
