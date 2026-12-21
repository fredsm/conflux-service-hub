package store

import (
	"context"
	"database/sql"
)

func migrateBlueprintDeployments(ctx context.Context, tx *sql.Tx) error {
	for _, sql := range []string{
		"CREATE TABLE blueprint_deployments (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0), blueprint_id TEXT NOT NULL, blueprint_revision INTEGER NOT NULL, definition BLOB NOT NULL, FOREIGN KEY(blueprint_id,blueprint_revision) REFERENCES blueprint_revisions(blueprint_id,revision))",
		"CREATE TABLE blueprint_deployment_revisions (deployment_id TEXT NOT NULL REFERENCES blueprint_deployments(id), revision INTEGER NOT NULL CHECK(revision>0), blueprint_id TEXT NOT NULL, blueprint_revision INTEGER NOT NULL, definition BLOB NOT NULL, PRIMARY KEY(deployment_id,revision), FOREIGN KEY(blueprint_id,blueprint_revision) REFERENCES blueprint_revisions(blueprint_id,revision))",
		"CREATE TABLE blueprint_flux_owners (flux_id TEXT PRIMARY KEY REFERENCES fluxes(id), deployment_id TEXT NOT NULL REFERENCES blueprint_deployments(id), service_key TEXT NOT NULL, UNIQUE(deployment_id,service_key))",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (21,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=21",
	} {
		if _, e := tx.ExecContext(ctx, sql); e != nil {
			return e
		}
	}
	return nil
}
