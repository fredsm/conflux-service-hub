package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// The security tables are private to the store. Subsequent phases will add
// typed operations; no generic CRUD endpoint exposes these tables.
var securitySchema = []string{
	"CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), created_at TEXT NOT NULL)",
	"CREATE TABLE roles (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE)",
	"INSERT INTO roles VALUES ('administrator','Administrator')",
	"CREATE TABLE permissions (role_id TEXT NOT NULL REFERENCES roles(id), permission TEXT NOT NULL, PRIMARY KEY(role_id,permission))",
	"CREATE TABLE user_roles (user_id TEXT NOT NULL REFERENCES users(id), role_id TEXT NOT NULL REFERENCES roles(id), PRIMARY KEY(user_id,role_id))",
	"CREATE TABLE sessions (token_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), expires_at TEXT NOT NULL, created_at TEXT NOT NULL)",
	"CREATE TABLE client_identities (id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)))",
	"CREATE TABLE client_credentials (id TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES client_identities(id), token_hash BLOB NOT NULL UNIQUE, expires_at TEXT, revoked_at TEXT)",
	"CREATE TABLE access_policies (id TEXT PRIMARY KEY, definition BLOB NOT NULL, revision INTEGER NOT NULL CHECK(revision > 0))",
	"CREATE TABLE vault_records (id TEXT NOT NULL, version INTEGER NOT NULL CHECK(version > 0), key_version INTEGER NOT NULL CHECK(key_version > 0), nonce BLOB NOT NULL, ciphertext BLOB NOT NULL, PRIMARY KEY(id,version))",
	"CREATE TABLE audit_events (id INTEGER PRIMARY KEY, occurred_at TEXT NOT NULL, actor_kind TEXT NOT NULL, actor_id TEXT NOT NULL, action TEXT NOT NULL, target_id TEXT NOT NULL, outcome TEXT NOT NULL)",
	"INSERT INTO schema_migrations (version, applied_at) VALUES (4, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
	"PRAGMA user_version = 4",
}

// BootstrapAdmin creates exactly one initial administrator, atomically with its
// role and audit entry. The caller must be a trusted local provisioning command.
func (s *Store) BootstrapAdmin(ctx context.Context, id, username, passwordHash string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return err }
	defer tx.Rollback()
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&count); err != nil { return err }
	if count != 0 { return errors.New("initial administrator already provisioned") }
	if _, err = tx.ExecContext(ctx, "DELETE FROM platform_settings WHERE key=?", bootstrapTokenKey); err != nil { return err }
	if err = insertInitialAdministrator(ctx, tx, id, username, passwordHash, time.Now()); err != nil { return err }
	return tx.Commit()
}

func insertInitialAdministrator(ctx context.Context, tx *sql.Tx, id, username, passwordHash string, at time.Time) error {
	now := at.UTC().Format(time.RFC3339Nano)
	var err error
	if _, err = tx.ExecContext(ctx, "INSERT INTO users(id,username,password_hash,enabled,created_at) VALUES (?,?,?,1,?)", id, username, passwordHash, now); err != nil { return err }
	if _, err = tx.ExecContext(ctx, "INSERT INTO user_roles VALUES (?,'administrator')", id); err != nil { return err }
	return auditLocal(ctx, tx, now, "administrator.bootstrap", id)
}

// RecoverAdmin changes an existing administrator password and removes sessions,
// never creates a new identity or silently grants privileges.
func (s *Store) RecoverAdmin(ctx context.Context, username, passwordHash string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return err }
	defer tx.Rollback()
	var id string
	err = tx.QueryRowContext(ctx, "SELECT u.id FROM users u JOIN user_roles r ON u.id=r.user_id WHERE u.username=? AND u.enabled=1 AND r.role_id='administrator'", username).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) { return errors.New("active administrator not found") }
	if err != nil { return err }
	if _, err = tx.ExecContext(ctx, "UPDATE users SET password_hash=?,failed_logins=0 WHERE id=?", passwordHash, id); err != nil { return err }
	if _, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id=?", id); err != nil { return err }
	if err = auditLocal(ctx, tx, time.Now().UTC().Format(time.RFC3339Nano), "administrator.recover", id); err != nil { return err }
	return tx.Commit()
}

func auditLocal(ctx context.Context, tx *sql.Tx, now, action, target string) error {
	at,err:=time.Parse(time.RFC3339Nano,now);if err!=nil{return err}
	return audit(ctx,tx,at,"internal","local-provisioning",action,target,"success")
}
