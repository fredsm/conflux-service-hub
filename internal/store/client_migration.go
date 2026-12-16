package store

import (
	"context"
	"database/sql"
)

func migrateClientSecurity(ctx context.Context,tx *sql.Tx)error{
	// Schema 4/5 had placeholder tables but no issued machine credentials.
	// Never accept pre-contract tokens or unvalidated policy definitions.
	for _,stmt:=range []string{
		"ALTER TABLE client_identities ADD COLUMN description TEXT NOT NULL DEFAULT ''",
		"ALTER TABLE client_identities ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE client_identities ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE client_identities ADD COLUMN last_used_at INTEGER",
		"DROP TABLE client_credentials",
		"CREATE TABLE client_credentials (id TEXT PRIMARY KEY NOT NULL, client_id TEXT NOT NULL REFERENCES client_identities(id), token_hash BLOB NOT NULL UNIQUE CHECK(length(token_hash)=32), label TEXT NOT NULL, scopes BLOB NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>created_at), revoked_at INTEGER, last_used_at INTEGER)",
		"CREATE INDEX client_credentials_client ON client_credentials(client_id)",
		"ALTER TABLE access_policies ADD COLUMN client_id TEXT REFERENCES client_identities(id)",
		"ALTER TABLE access_policies ADD COLUMN enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1))",
		"ALTER TABLE access_policies ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0",
		"CREATE INDEX client_policies ON access_policies(client_id,enabled)",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (6,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=6",
	}{
		if _,err:=tx.ExecContext(ctx,stmt);err!=nil{return err}
	}
	return nil
}
