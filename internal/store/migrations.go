package store

import (
	"context"
	"database/sql"
	"fmt"
)

// migrateSteps retains the published, sequential migration history. Only the
// migrator or transitional legacy opener calls it. Target is private so tests
// can construct real historical fixtures without rewriting migration SQL.
func migrateSteps(ctx context.Context, tx *sql.Tx, current, target int) error {
	if current < 0 || target < current || target > SchemaVersion {
		return fmt.Errorf("unsupported database migration %d -> %d", current, target)
	}
	if current == 0 && target >= 1 {
		for _, stmt := range []string{
			"CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)",
			"CREATE TABLE platform_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
			"INSERT INTO schema_migrations (version, applied_at) VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
			"PRAGMA user_version = 1",
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 1: %w", err)
			}
		}
	}
	if current < 2 && target >= 2 {
		for _, stmt := range []string{
			"CREATE TABLE fluxes (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision > 0), definition BLOB NOT NULL)",
			"INSERT INTO schema_migrations (version, applied_at) VALUES (2, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
			"PRAGMA user_version = 2",
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 2: %w", err)
			}
		}
	}
	if current < 3 && target >= 3 {
		for _, stmt := range []string{
			"CREATE TABLE flux_revisions (flux_id TEXT NOT NULL, revision INTEGER NOT NULL, definition BLOB NOT NULL, PRIMARY KEY(flux_id,revision), FOREIGN KEY(flux_id) REFERENCES fluxes(id))",
			"INSERT INTO flux_revisions SELECT id,revision,definition FROM fluxes",
			"CREATE TABLE flux_drafts (id TEXT PRIMARY KEY, base_revision INTEGER NOT NULL, definition BLOB NOT NULL)",
			"CREATE TABLE resources (id TEXT PRIMARY KEY, definition BLOB NOT NULL)",
			"INSERT INTO schema_migrations (version, applied_at) VALUES (3, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
			"PRAGMA user_version = 3",
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 3: %w", err)
			}
		}
	}
	if current < 4 && target >= 4 {
		for _, stmt := range securitySchema {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 4: %w", err)
			}
		}
	}
	if current < 5 && target >= 5 {
		if err := migrateHumanSecurity(ctx, tx); err != nil {
			return fmt.Errorf("migration 5: %w", err)
		}
	}
	if current < 6 && target >= 6 {
		if err := migrateClientSecurity(ctx, tx); err != nil {
			return fmt.Errorf("migration 6: %w", err)
		}
	}
	if current < 7 && target >= 7 {
		if err := migrateVault(ctx, tx); err != nil {
			return fmt.Errorf("migration 7: %w", err)
		}
	}
	if current < 8 && target >= 8 {
		if err := migrateConnectivity(ctx, tx); err != nil {
			return fmt.Errorf("migration 8: %w", err)
		}
	}
	if current < 9 && target >= 9 {
		// Schema 9 admits new TLS profile and Vault material types. Old
		// executables must not interpret their configuration as schema 8.
		for _, stmt := range []string{"INSERT INTO schema_migrations(version,applied_at) VALUES (9,strftime('%Y-%m-%dT%H:%M:%fZ','now'))", "PRAGMA user_version=9"} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 9: %w", err)
			}
		}
	}
	if current < 10 && target >= 10 {
		if err := migrateClientCertificates(ctx, tx); err != nil {
			return fmt.Errorf("migration 10: %w", err)
		}
	}
	if current < 11 && target >= 11 {
		// Schema 11 permits explicit listener activation. Legacy records remain disabled.
		for _, stmt := range []string{"INSERT INTO schema_migrations(version,applied_at) VALUES (11,strftime('%Y-%m-%dT%H:%M:%fZ','now'))", "PRAGMA user_version=11"} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 11: %w", err)
			}
		}
	}
	if current < 12 && target >= 12 {
		if err := migratePipelines(ctx, tx); err != nil {
			return fmt.Errorf("migration 12: %w", err)
		}
	}
	if current < 13 && target >= 13 {
		if err := migratePayloadCrypto(ctx, tx); err != nil {
			return fmt.Errorf("migration 13: %w", err)
		}
	}
	if current < 14 && target >= 14 {
		// Schema 14 introduces CDN settings and typed cache policies; older binaries cannot safely interpret them.
		for _, stmt := range []string{"INSERT INTO schema_migrations(version,applied_at) VALUES (14,strftime('%Y-%m-%dT%H:%M:%fZ','now'))", "PRAGMA user_version=14"} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 14: %w", err)
			}
		}
	}
	if current < 15 && target >= 15 {
		if err := migrateFileServices(ctx, tx); err != nil {
			return fmt.Errorf("migration 15: %w", err)
		}
	}
	if current < 16 && target >= 16 {
		if err := migrateWorkerGroups(ctx, tx); err != nil {
			return fmt.Errorf("migration 16: %w", err)
		}
	}
	if current < 17 && target >= 17 {
		if err := migrateSoftware(ctx, tx); err != nil {
			return fmt.Errorf("migration 17: %w", err)
		}
	}
	if current < 18 && target >= 18 {
		// Network resource and listener contracts cannot be decoded by schema-17 binaries.
		for _, stmt := range []string{"INSERT INTO schema_migrations(version,applied_at) VALUES (18,strftime('%Y-%m-%dT%H:%M:%fZ','now'))", "PRAGMA user_version=18"} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 18: %w", err)
			}
		}
	}
	if current < 19 && target >= 19 {
		// Schema 19 adds restrictive destination policy fields. Older binaries must never ignore them.
		for _, stmt := range []string{"INSERT INTO schema_migrations(version,applied_at) VALUES (19,strftime('%Y-%m-%dT%H:%M:%fZ','now'))", "PRAGMA user_version=19"} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 19: %w", err)
			}
		}
	}
	if current < 20 && target >= 20 {
		if err := migrateBlueprints(ctx, tx); err != nil {
			return fmt.Errorf("migration 20: %w", err)
		}
	}
	if current < 21 && target >= 21 {
		if err := migrateBlueprintDeployments(ctx, tx); err != nil {
			return fmt.Errorf("migration 21: %w", err)
		}
	}
	if current < 22 && target >= 22 {
		if err := migrateGitConfiguration(ctx, tx); err != nil {
			return fmt.Errorf("migration 22: %w", err)
		}
	}
	if current < 23 && target >= 23 {
		if err := migrateReconciliation(ctx, tx); err != nil {
			return fmt.Errorf("migration 23: %w", err)
		}
	}
	if current < 24 && target >= 24 {
		if err := migrateTopology(ctx, tx); err != nil {
			return fmt.Errorf("migration 24: %w", err)
		}
	}
	if current < 25 && target >= 25 {
		if err := migrateRemoteAgents(ctx, tx); err != nil {
			return fmt.Errorf("migration 25: %w", err)
		}
	}
	if current < 26 && target >= 26 {
		if err := migrateRemoteWork(ctx, tx); err != nil {
			return fmt.Errorf("migration 26: %w", err)
		}
	}
	if current < 27 && target >= 27 {
		if err := migratePolicyLibrary(ctx, tx); err != nil {
			return fmt.Errorf("migration 27: %w", err)
		}
	}
	if current < 28 && target >= 28 {
		// Protected CA key records must never be managed by older binaries.
		for _, stmt := range []string{
			"INSERT INTO permissions(role_id,permission) VALUES('administrator','management.certificate-authorities.write') ON CONFLICT DO NOTHING",
			"INSERT INTO schema_migrations(version,applied_at) VALUES (28,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
			"PRAGMA user_version=28",
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration 28: %w", err)
			}
		}
	}
	if current < 29 && target >= 29 {
		if err := migrateCertificateIssuance(ctx, tx); err != nil {
			return fmt.Errorf("migration 29: %w", err)
		}
	}
	if current < 30 && target >= 30 {
		if err := migrateCSR(ctx, tx); err != nil {
			return fmt.Errorf("migration 30: %w", err)
		}
	}
	return nil
}
