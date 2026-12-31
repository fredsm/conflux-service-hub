package store

import (
	"context"
	"database/sql"
)

func migrateCSR(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE TABLE certificate_csr_issuances (
            certificate_id TEXT NOT NULL,
            certificate_version INTEGER NOT NULL,
            csr_sha256 TEXT NOT NULL CHECK(length(csr_sha256)=64),
            key_custody TEXT NOT NULL CHECK(key_custody IN ('managed','external')),
            PRIMARY KEY(certificate_id,certificate_version),
            FOREIGN KEY(certificate_id,certificate_version) REFERENCES certificate_issuances(certificate_id,certificate_version)
        )`,
		"INSERT INTO schema_migrations(version,applied_at) VALUES (30,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=30",
	} {
		if _, e := tx.ExecContext(ctx, q); e != nil {
			return e
		}
	}
	return nil
}
