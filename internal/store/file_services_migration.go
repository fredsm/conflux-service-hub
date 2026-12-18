package store

import (
	"context"
	"database/sql"
)

// Schema 15 persists metadata only. File bytes, staging inodes, Vault key
// material and cache contents do not belong in SQLite. No migration grants
// filesystem permission or creates an active service or client credential.
func migrateFileServices(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range []string{
		`CREATE TABLE file_upload_sessions (
			id TEXT PRIMARY KEY NOT NULL CHECK(length(id) BETWEEN 16 AND 128),
			flux_id TEXT NOT NULL REFERENCES fluxes(id),
			flux_revision INTEGER NOT NULL CHECK(flux_revision>0),
			share_id TEXT NOT NULL REFERENCES connectivity_managed(id),
			share_revision INTEGER NOT NULL CHECK(share_revision>0),
			storage_id TEXT NOT NULL REFERENCES connectivity_managed(id),
			storage_revision INTEGER NOT NULL CHECK(storage_revision>0),
			client_id TEXT NOT NULL REFERENCES client_identities(id),
			credential_kind TEXT NOT NULL CHECK(credential_kind IN ('bearer','mtls','ssh-key','webdav')),
			credential_id TEXT NOT NULL CHECK(length(credential_id) BETWEEN 1 AND 128),
			protocol TEXT NOT NULL CHECK(protocol IN ('https','sftp','webdav')),
			object_path TEXT NOT NULL CHECK(length(object_path) BETWEEN 1 AND 1024),
			staging_id TEXT NOT NULL UNIQUE CHECK(length(staging_id) BETWEEN 16 AND 128),
			storage_identity TEXT NOT NULL CHECK(length(storage_identity) BETWEEN 1 AND 256),
			destination_version TEXT NOT NULL CHECK(length(destination_version)<=128),
			expected_bytes INTEGER NOT NULL CHECK(expected_bytes>=0 AND expected_bytes<=1099511627776),
			received_bytes INTEGER NOT NULL DEFAULT 0 CHECK(received_bytes>=0 AND received_bytes<=expected_bytes),
			expected_sha256 BLOB CHECK(expected_sha256 IS NULL OR length(expected_sha256)=32),
			overwrite INTEGER NOT NULL CHECK(overwrite IN (0,1)),
			state TEXT NOT NULL CHECK(state IN ('created','receiving','interrupted','verifying','committing','completed','canceled','expired','failed')),
			created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL CHECK(updated_at>=created_at),
			expires_at INTEGER NOT NULL CHECK(expires_at>created_at)
		)`,
		"CREATE INDEX file_upload_expiry ON file_upload_sessions(state,expires_at)",
		"CREATE INDEX file_upload_owner ON file_upload_sessions(client_id,share_id,state)",
		`CREATE TABLE file_transfer_reservations (
			upload_id TEXT PRIMARY KEY NOT NULL REFERENCES file_upload_sessions(id),
			reserved_bytes INTEGER NOT NULL CHECK(reserved_bytes>=0),
			staging_bytes INTEGER NOT NULL CHECK(staging_bytes>=0),
			reserved_files INTEGER NOT NULL CHECK(reserved_files>=0),
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE file_quota_usage (
			share_id TEXT PRIMARY KEY NOT NULL REFERENCES connectivity_managed(id),
			share_revision INTEGER NOT NULL CHECK(share_revision>0),
			committed_bytes INTEGER NOT NULL CHECK(committed_bytes>=0),
			committed_files INTEGER NOT NULL CHECK(committed_files>=0),
			reconciled_at INTEGER NOT NULL,
			dirty INTEGER NOT NULL DEFAULT 1 CHECK(dirty IN (0,1))
		)`,
		`CREATE TABLE file_client_quota_usage (
			share_id TEXT NOT NULL REFERENCES file_quota_usage(share_id),
			client_id TEXT NOT NULL REFERENCES client_identities(id),
			committed_bytes INTEGER NOT NULL CHECK(committed_bytes>=0),
			committed_files INTEGER NOT NULL CHECK(committed_files>=0),
			PRIMARY KEY(share_id,client_id)
		)`,
		`CREATE TABLE file_mutation_journal (
			id TEXT PRIMARY KEY NOT NULL CHECK(length(id) BETWEEN 16 AND 128),
			upload_id TEXT UNIQUE REFERENCES file_upload_sessions(id),
			flux_id TEXT NOT NULL REFERENCES fluxes(id),
			flux_revision INTEGER NOT NULL CHECK(flux_revision>0),
			share_id TEXT NOT NULL REFERENCES connectivity_managed(id),
			share_revision INTEGER NOT NULL CHECK(share_revision>0),
			storage_id TEXT NOT NULL REFERENCES connectivity_managed(id),
			storage_revision INTEGER NOT NULL CHECK(storage_revision>0),
			client_id TEXT NOT NULL REFERENCES client_identities(id),
			storage_identity TEXT NOT NULL CHECK(length(storage_identity) BETWEEN 1 AND 256),
			operation TEXT NOT NULL CHECK(operation IN ('create','overwrite','mkdir','rename','copy','delete','rmdir')),
			object_path TEXT NOT NULL CHECK(length(object_path) BETWEEN 1 AND 1024),
			destination_path TEXT NOT NULL DEFAULT '' CHECK(length(destination_path)<=1024),
			expected_version TEXT NOT NULL DEFAULT '' CHECK(length(expected_version)<=128),
			published_version TEXT NOT NULL DEFAULT '' CHECK(length(published_version)<=128),
			state TEXT NOT NULL CHECK(state IN ('prepared','published','finalized','reconcile','aborted')),
			created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL CHECK(updated_at>=created_at)
		)`,
		"CREATE INDEX file_mutation_recovery ON file_mutation_journal(state,updated_at)",
		`CREATE TABLE client_ssh_keys (
			fingerprint TEXT PRIMARY KEY NOT NULL CHECK(length(fingerprint) BETWEEN 32 AND 128),
			client_id TEXT NOT NULL REFERENCES client_identities(id),
			label TEXT NOT NULL CHECK(length(label) BETWEEN 1 AND 128),
			public_key BLOB NOT NULL CHECK(length(public_key) BETWEEN 1 AND 16384),
			scopes BLOB NOT NULL CHECK(length(scopes) BETWEEN 1 AND 16384),
			created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
			revoked_at INTEGER, last_used_at INTEGER
		)`,
		"CREATE INDEX client_ssh_key_owner ON client_ssh_keys(client_id,expires_at)",
		`CREATE TABLE webdav_properties (
			share_id TEXT NOT NULL REFERENCES connectivity_managed(id),
			share_revision INTEGER NOT NULL CHECK(share_revision>0),
			object_path TEXT NOT NULL CHECK(length(object_path)<=1024),
			namespace TEXT NOT NULL CHECK(length(namespace)<=1024),
			name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 256),
			value BLOB NOT NULL CHECK(length(value)<=16384),
			PRIMARY KEY(share_id,share_revision,object_path,namespace,name)
		)`,
		`CREATE TABLE webdav_locks (
			token_hash BLOB PRIMARY KEY NOT NULL CHECK(length(token_hash)=32),
			share_id TEXT NOT NULL REFERENCES connectivity_managed(id),
			share_revision INTEGER NOT NULL CHECK(share_revision>0),
			client_id TEXT NOT NULL REFERENCES client_identities(id),
			object_path TEXT NOT NULL CHECK(length(object_path)<=1024),
			depth INTEGER NOT NULL CHECK(depth IN (0,-1)),
			created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>created_at)
		)`,
		"CREATE INDEX webdav_lock_scope ON webdav_locks(share_id,share_revision,expires_at)",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (15,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=15",
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
