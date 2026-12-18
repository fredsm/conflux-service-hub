package store

import (
	"context"
	"database/sql"
)

func migratePayloadCrypto(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range []string{
		"CREATE TABLE payload_crypto_grants (record_id TEXT NOT NULL REFERENCES vault_entries(id),flux_id TEXT NOT NULL,operation TEXT NOT NULL,PRIMARY KEY(record_id,flux_id,operation))",
		"CREATE TABLE payload_crypto_usage (fingerprint BLOB PRIMARY KEY NOT NULL CHECK(length(fingerprint)=32),encryptions INTEGER NOT NULL CHECK(encryptions>0 AND encryptions<=1048576))",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (13,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=13",
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
