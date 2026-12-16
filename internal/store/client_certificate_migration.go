package store

import (
	"context"
	"database/sql"
)

func migrateClientCertificates(ctx context.Context,tx *sql.Tx)error{
	for _,stmt:=range []string{
		"CREATE TABLE client_certificates (fingerprint TEXT PRIMARY KEY NOT NULL CHECK(length(fingerprint)=64), client_id TEXT NOT NULL REFERENCES client_identities(id), label TEXT NOT NULL, trust_profile_id TEXT NOT NULL, scopes BLOB NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>created_at), certificate_not_after INTEGER NOT NULL CHECK(certificate_not_after>=expires_at), revoked_at INTEGER, last_used_at INTEGER)",
		"CREATE INDEX client_certificate_client ON client_certificates(client_id,fingerprint)",
		"CREATE INDEX client_certificate_trust ON client_certificates(trust_profile_id,expires_at)",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (10,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=10",
	}{if _,err:=tx.ExecContext(ctx,stmt);err!=nil{return err}}
	return nil
}
