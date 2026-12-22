package store

import (
	"context"
	"database/sql"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

func migrateRemoteAgents(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		"CREATE TABLE remote_agent_credentials (fingerprint TEXT PRIMARY KEY, node_id TEXT NOT NULL, node_revision INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER, last_seen INTEGER, report BLOB, FOREIGN KEY(node_id,node_revision) REFERENCES topology_node_revisions(node_id,revision))",
		"CREATE INDEX remote_agent_credentials_node ON remote_agent_credentials(node_id,node_revision)",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (25,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=25",
	} {
		if _, e := tx.ExecContext(ctx, q); e != nil {
			return e
		}
	}
	for _, role := range security.Roles() {
		for _, p := range role.Permissions {
			if p != security.RemoteAgentWrite {
				continue
			}
			if _, e := tx.ExecContext(ctx, "INSERT INTO permissions(role_id,permission) VALUES(?,?) ON CONFLICT(role_id,permission) DO NOTHING", role.ID, p); e != nil {
				return e
			}
		}
	}
	return nil
}
