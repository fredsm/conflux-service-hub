package store

import (
	"context"
	"database/sql"
 "os"
	"path/filepath"
	"testing"
)

func TestMigrateSchema3PreservesConfiguration(t *testing.T) {
	ctx:=context.Background()
	path:=filepath.Join(t.TempDir(),"legacy.db")
	if e:=os.WriteFile(path,nil,0600);e!=nil{t.Fatal(e)}
 db,e:=sql.Open("sqlite",path);if e!=nil{t.Fatal(e)}
	// A representative schema-3 database with live configuration and history.
	_,e=db.Exec(`
CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
INSERT INTO schema_migrations VALUES (1,'old'),(2,'old'),(3,'old');
CREATE TABLE platform_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO platform_settings VALUES ('test','retained');
CREATE TABLE fluxes (id TEXT PRIMARY KEY, revision INTEGER NOT NULL, definition BLOB NOT NULL);
CREATE TABLE flux_revisions (flux_id TEXT NOT NULL, revision INTEGER NOT NULL, definition BLOB NOT NULL, PRIMARY KEY(flux_id,revision));
INSERT INTO fluxes VALUES ('legacy',1,'{}');
INSERT INTO flux_revisions VALUES ('legacy',1,'{}');
CREATE TABLE flux_drafts (id TEXT PRIMARY KEY, base_revision INTEGER NOT NULL, definition BLOB NOT NULL);
CREATE TABLE resources (id TEXT PRIMARY KEY, definition BLOB NOT NULL);
PRAGMA user_version=3;`)
	if e!=nil{t.Fatal(e)};if e=db.Close();e!=nil{t.Fatal(e)}
	s,e:=Open(ctx,path);if e!=nil{t.Fatal(e)};defer s.Close()
	if e=s.Health(ctx);e!=nil{t.Fatal(e)}
	var value string
	if e=s.db.QueryRow("SELECT value FROM platform_settings WHERE key='test'").Scan(&value);e!=nil||value!="retained"{t.Fatalf("%q %v",value,e)}
	var count int
	if e=s.db.QueryRow("SELECT count(*) FROM flux_revisions").Scan(&count);e!=nil||count!=1{t.Fatalf("lost revision: %d %v",count,e)}
	if e=s.db.QueryRow("SELECT count(*) FROM schema_migrations").Scan(&count);e!=nil||count!=SchemaVersion{t.Fatalf("migration history: %d %v",count,e)}
}

func TestAdminBootstrapAndRecovery(t *testing.T) {
	ctx:=context.Background()
	s,e:=Open(ctx,filepath.Join(t.TempDir(),"db"));if e!=nil{t.Fatal(e)};defer s.Close()
	if e=s.BootstrapAdmin(ctx,"id","admin","hash1");e!=nil{t.Fatal(e)}
	if e=s.BootstrapAdmin(ctx,"other","other","hash2");e==nil{t.Fatal("duplicate bootstrap")}
	if _,e=s.db.Exec("INSERT INTO sessions VALUES ('token','id',100,1,'session',1,1)");e!=nil{t.Fatal(e)}
	if e=s.RecoverAdmin(ctx,"unknown","hash2");e==nil{t.Fatal("recovered unknown admin")}
	if e=s.RecoverAdmin(ctx,"admin","hash2");e!=nil{t.Fatal(e)}
	var hash string
	if e=s.db.QueryRow("SELECT password_hash FROM users WHERE id='id'").Scan(&hash);e!=nil||hash!="hash2"{t.Fatal("password not reset")}
	var count int
	if e=s.db.QueryRow("SELECT count(*) FROM sessions").Scan(&count);e!=nil||count!=0{t.Fatal("session not revoked")}
	if e=s.db.QueryRow("SELECT count(*) FROM audit_events").Scan(&count);e!=nil||count!=2{t.Fatalf("audit count %d %v",count,e)}
}


// Versions of one Vault record must coexist while each record/version pair
// is unique. The schema deliberately uses a composite primary key.
func TestVaultRecordVersionIdentity(t *testing.T) {
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const insert = "INSERT INTO vault_records (id,version,key_version,nonce,ciphertext) VALUES (?,?,1,?,?)"
	for _, version := range []int{1, 2} {
		if _, err := s.db.Exec(insert, "record", version, []byte("nonce"), []byte("ciphertext")); err != nil {
			t.Fatalf("insert version %d: %v", version, err)
		}
	}
	if _, err := s.db.Exec(insert, "record", 1, []byte("nonce"), []byte("ciphertext")); err == nil {
		t.Fatal("duplicate record version accepted")
	}
	if _, err := s.db.Exec(insert, nil, 1, []byte("nonce"), []byte("ciphertext")); err == nil {
		t.Fatal("null record ID accepted")
	}
}
