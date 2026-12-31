package store

import (
	"context"
	"database/sql"
)

func migrateCertificateIssuance(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range []string{
		`CREATE TABLE certificate_issuances (
            certificate_id TEXT NOT NULL,
            certificate_version INTEGER NOT NULL CHECK(certificate_version>0),
            issuer_id TEXT NOT NULL,
            issuer_version INTEGER NOT NULL CHECK(issuer_version>0),
            issuer_fingerprint TEXT NOT NULL CHECK(length(issuer_fingerprint)=64),
            serial TEXT NOT NULL CHECK(length(serial) BETWEEN 1 AND 32),
            fingerprint TEXT NOT NULL UNIQUE CHECK(length(fingerprint)=64),
            purpose TEXT NOT NULL CHECK(purpose IN ('server','client')),
            issued_at INTEGER NOT NULL,
            not_before INTEGER NOT NULL,
            not_after INTEGER NOT NULL CHECK(not_after>not_before),
            PRIMARY KEY(certificate_id,certificate_version),
            UNIQUE(issuer_fingerprint,serial),
            FOREIGN KEY(certificate_id,certificate_version) REFERENCES vault_records(id,version),
            FOREIGN KEY(issuer_id,issuer_version) REFERENCES vault_records(id,version)
        )`,
		"CREATE INDEX certificate_issuance_issuer ON certificate_issuances(issuer_id,certificate_id,certificate_version)",
		"INSERT INTO permissions(role_id,permission) VALUES('administrator','management.certificates.issue') ON CONFLICT DO NOTHING",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (29,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=29",
	} {
		if _, e := tx.ExecContext(ctx, stmt); e != nil {
			return e
		}
	}
	return nil
}
