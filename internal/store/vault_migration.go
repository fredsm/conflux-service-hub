package store

import("context";"database/sql";"errors")

func migrateVault(ctx context.Context,tx *sql.Tx)error{
	var n int
	if e:=tx.QueryRowContext(ctx,"SELECT count(*) FROM vault_records").Scan(&n);e!=nil{return e}
	if n!=0{return errors.New("legacy vault records have no key registry; manual recovery required")}
	for _,stmt:=range []string{
		"CREATE TABLE vault_keys (version INTEGER PRIMARY KEY CHECK(version>0),fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),created_at INTEGER NOT NULL)",
		"CREATE TABLE vault_state (id INTEGER PRIMARY KEY CHECK(id=1),active_version INTEGER NOT NULL REFERENCES vault_keys(version))",
		"CREATE TABLE vault_entries (id TEXT PRIMARY KEY NOT NULL,kind TEXT NOT NULL,name TEXT NOT NULL,description TEXT NOT NULL,tags BLOB NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),expires_at INTEGER,version INTEGER NOT NULL CHECK(version>0),revision INTEGER NOT NULL CHECK(revision>0),created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL)",
		"CREATE TABLE vault_grants (record_id TEXT NOT NULL REFERENCES vault_entries(id),flux_id TEXT NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(record_id,flux_id))",
		"ALTER TABLE vault_records ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0",
		"INSERT INTO schema_migrations(version,applied_at) VALUES (7,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
		"PRAGMA user_version=7",
	}{if _,e:=tx.ExecContext(ctx,stmt);e!=nil{return e}}
	return nil
}
