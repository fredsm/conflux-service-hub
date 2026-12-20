package store

import (
	"context"
	"database/sql"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

// Schema 17 is additive. Later phases populate the inventory and operation
// tables; at this checkpoint only registry/definition metadata and grants
// have write paths.
func migrateSoftware(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range []string{
		"CREATE TABLE software_registries (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL)",
		"CREATE TABLE software_registry_revisions (registry_id TEXT NOT NULL REFERENCES software_registries(id), revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL, credential_id TEXT REFERENCES vault_entries(id), PRIMARY KEY(registry_id,revision))",
		"CREATE TABLE software_definitions (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL)",
		"CREATE TABLE software_definition_revisions (software_id TEXT NOT NULL REFERENCES software_definitions(id), revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL, registry_id TEXT NOT NULL, registry_revision INTEGER NOT NULL, key_id TEXT REFERENCES vault_entries(id), PRIMARY KEY(software_id,revision), FOREIGN KEY(registry_id,registry_revision) REFERENCES software_registry_revisions(registry_id,revision))",
		"CREATE TABLE software_vault_grants (registry_id TEXT NOT NULL, registry_revision INTEGER NOT NULL, record_id TEXT NOT NULL REFERENCES vault_entries(id), record_version INTEGER NOT NULL CHECK(record_version>0), operation TEXT NOT NULL CHECK(operation='acquire'), created_at INTEGER NOT NULL, PRIMARY KEY(registry_id,registry_revision,record_id,operation), FOREIGN KEY(registry_id,registry_revision) REFERENCES software_registry_revisions(registry_id,revision))",
		"CREATE TABLE software_releases (id TEXT PRIMARY KEY, software_id TEXT NOT NULL, software_revision INTEGER NOT NULL, version TEXT NOT NULL, prerelease INTEGER NOT NULL CHECK(prerelease IN (0,1)), metadata BLOB NOT NULL, FOREIGN KEY(software_id,software_revision) REFERENCES software_definition_revisions(software_id,revision))",
		"CREATE TABLE software_artifacts (digest TEXT PRIMARY KEY CHECK(length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*'), size INTEGER NOT NULL CHECK(size>0), state TEXT NOT NULL CHECK(state IN ('acquired','verified','quarantined','revoked')), created_at INTEGER NOT NULL)",
		"CREATE TABLE software_release_artifacts (release_id TEXT NOT NULL REFERENCES software_releases(id), asset_id TEXT NOT NULL, os TEXT NOT NULL, arch TEXT NOT NULL, digest TEXT REFERENCES software_artifacts(digest), metadata BLOB NOT NULL, PRIMARY KEY(release_id,asset_id))",
		"CREATE TABLE software_verifications (id TEXT PRIMARY KEY, digest TEXT NOT NULL REFERENCES software_artifacts(digest), software_id TEXT NOT NULL, software_revision INTEGER NOT NULL, outcome TEXT NOT NULL, evidence BLOB NOT NULL, created_at INTEGER NOT NULL, FOREIGN KEY(software_id,software_revision) REFERENCES software_definition_revisions(software_id,revision))",
		"CREATE TABLE software_publications (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0), digest TEXT NOT NULL REFERENCES software_artifacts(digest), enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), definition BLOB NOT NULL)",
		"CREATE TABLE software_deployments (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL)",
		"CREATE TABLE software_deployment_revisions (deployment_id TEXT NOT NULL REFERENCES software_deployments(id), revision INTEGER NOT NULL CHECK(revision>0), software_id TEXT NOT NULL, software_revision INTEGER NOT NULL, digest TEXT NOT NULL REFERENCES software_artifacts(digest), definition BLOB NOT NULL, PRIMARY KEY(deployment_id,revision), FOREIGN KEY(software_id,software_revision) REFERENCES software_definition_revisions(software_id,revision))",
		"CREATE TABLE software_deployment_observations (deployment_id TEXT PRIMARY KEY REFERENCES software_deployments(id), revision INTEGER NOT NULL, digest TEXT REFERENCES software_artifacts(digest), observation BLOB NOT NULL, observed_at INTEGER NOT NULL, FOREIGN KEY(deployment_id,revision) REFERENCES software_deployment_revisions(deployment_id,revision))",
		"CREATE TABLE software_jobs (id TEXT PRIMARY KEY, kind TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','running','succeeded','failed','cancelled','recovery-required')), definition BLOB NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)",
		"CREATE TABLE software_operations (id TEXT PRIMARY KEY, deployment_id TEXT NOT NULL REFERENCES software_deployments(id), job_id TEXT REFERENCES software_jobs(id), previous_digest TEXT REFERENCES software_artifacts(digest), next_digest TEXT REFERENCES software_artifacts(digest), phase TEXT NOT NULL, metadata BLOB NOT NULL, updated_at INTEGER NOT NULL)",
		"CREATE TABLE software_retention_policies (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0), definition BLOB NOT NULL)",
		"CREATE INDEX software_releases_lookup ON software_releases(software_id,software_revision,version)",
		"CREATE INDEX software_jobs_state ON software_jobs(state,updated_at)",
		"CREATE INDEX software_registry_credentials ON software_registry_revisions(credential_id)",
		"CREATE INDEX software_definition_keys ON software_definition_revisions(key_id)",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (17,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=17",
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	for _, role := range security.Roles() {
		for _, p := range role.Permissions {
			switch p {
			case security.SoftwareRead, security.SoftwareRegistryWrite, security.SoftwareTrustWrite, security.SoftwareAcquire, security.SoftwarePublish, security.SoftwareDeploy, security.SoftwareRollback:
			default:
				continue
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO permissions(role_id,permission) VALUES (?,?) ON CONFLICT(role_id,permission) DO NOTHING", role.ID, p); err != nil {
				return err
			}
		}
	}
	return nil
}
