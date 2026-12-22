package store

import (
	"context"
	"database/sql"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

func migrateTopology(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		"CREATE TABLE topology_core_identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1), identity TEXT NOT NULL)",
		"INSERT INTO topology_core_identity(singleton,identity) VALUES(1,lower(hex(randomblob(16))))",
		"CREATE TABLE topology_nodes (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL)",
		"CREATE TABLE topology_node_revisions (node_id TEXT NOT NULL REFERENCES topology_nodes(id), revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL, PRIMARY KEY(node_id,revision))",
		`INSERT INTO topology_nodes(id,revision,definition) VALUES('local-core',1,'{"id":"local-core","name":"Local Core","kind":"local","enabled":true}')`,
		"INSERT INTO topology_node_revisions(node_id,revision,definition) SELECT id,revision,definition FROM topology_nodes",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (24,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=24",
	} {
		if _, e := tx.ExecContext(ctx, q); e != nil {
			return e
		}
	}
	for _, role := range security.Roles() {
		for _, p := range role.Permissions {
			if p != security.TopologyRead && p != security.TopologyWrite {
				continue
			}
			if _, e := tx.ExecContext(ctx, "INSERT INTO permissions(role_id,permission) VALUES(?,?) ON CONFLICT(role_id,permission) DO NOTHING", role.ID, p); e != nil {
				return e
			}
		}
	}
	return nil
}
