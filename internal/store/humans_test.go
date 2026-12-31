package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

func TestHumanLifecyclePermissionsAndSessions(t *testing.T){
	ctx:=context.Background()
	s,err:=Open(ctx,filepath.Join(t.TempDir(),"db"));if err!=nil{t.Fatal(err)};defer s.Close()
	now:=time.Unix(1700000000,0)
	if err=s.BootstrapAdmin(ctx,"admin-id","admin","admin-hash");err!=nil{t.Fatal(err)}
	login:=func(id,name string,at time.Time) SessionActor{
		t.Helper()
		c,e:=s.CredentialByName(ctx,name);if e!=nil{t.Fatal(e)}
		hash:=[]byte("hash-"+id)
		if _,e=s.CompleteLogin(ctx,c,id,hash,at);e!=nil{t.Fatal(e)}
		return SessionActor{UserID:c.UserID,TokenHash:hash}
	}
	admin:=login("admin-session","admin",now)
	add:=func(id,role string)User{
		t.Helper();u,e:=s.CreateUser(ctx,admin,id,id,role,"user-hash",now);if e!=nil{t.Fatal(e)};return u
	}
	add("viewer",security.Viewer)
	add("operator",security.Operator)
	add("security-admin",security.SecurityAdministrator)
	viewer:=login("viewer-session","viewer",now)
	sec:=login("security-session","security-admin",now)
	if !s.Allow(ctx,security.Principal{Kind:security.Human,ID:"viewer"},security.SystemRead)||s.Allow(ctx,security.Principal{Kind:security.Human,ID:"viewer"},security.UserWrite)||s.Allow(ctx,security.Principal{Kind:security.Client,ID:"admin-id"},security.UserWrite){t.Fatal("incorrect permission decision")}
	if _,e:=s.CreateUser(ctx,viewer,"bad","bad",security.Viewer,"hash",now);!errors.Is(e,ErrDenied){t.Fatalf("viewer created user: %v",e)}
	if _,e:=s.CreateUser(ctx,sec,"bad","bad",security.Administrator,"hash",now);!errors.Is(e,ErrDenied){t.Fatalf("security admin escalated: %v",e)}
	disabled:=false
	if _,e:=s.UpdateUser(ctx,admin,"admin-id",UserUpdate{Enabled:&disabled},now);!errors.Is(e,ErrUserConflict){t.Fatalf("last admin disabled: %v",e)}
	if _,e:=s.UpdateUser(ctx,sec,"admin-id",UserUpdate{Enabled:&disabled},now);!errors.Is(e,ErrDenied){t.Fatalf("security admin disabled administrator: %v",e)}
	adminRole:=security.Administrator
	if _,e:=s.UpdateUser(ctx,sec,"viewer",UserUpdate{Role:&adminRole},now);!errors.Is(e,ErrDenied){t.Fatalf("role escalation: %v",e)}
	if e:=s.RevokeSession(ctx,sec,"admin-session",now);!errors.Is(e,ErrDenied){t.Fatalf("privileged session revoked: %v",e)}
	if _,e:=s.UpdateUser(ctx,admin,"viewer",UserUpdate{Enabled:&disabled},now.Add(6*time.Minute));!errors.Is(e,ErrReauthenticate){t.Fatalf("missing recent auth: %v",e)}
	if e:=s.Reauthenticate(ctx,admin,"admin-hash",now.Add(6*time.Minute));e!=nil{t.Fatal(e)}
	if _,e:=s.UpdateUser(ctx,admin,"viewer",UserUpdate{Enabled:&disabled},now.Add(6*time.Minute));e!=nil{t.Fatal(e)}
	if _,e:=s.AuthenticateSession(ctx,viewer.TokenHash,now.Add(6*time.Minute));!errors.Is(e,ErrDenied){t.Fatalf("disabled user's session active: %v",e)}
	if _,e:=s.AuthenticateSession(ctx,sec.TokenHash,now.Add(31*time.Minute));!errors.Is(e,ErrDenied){t.Fatalf("idle session active: %v",e)}
	if e:=s.RecordLoginFailure(ctx,"operator",now);e!=nil{t.Fatal(e)}
	u,e:=s.User(ctx,"operator");if e!=nil||u.FailedLogins!=1{t.Fatalf("failed login not persisted: %+v %v",u,e)}
	op:=login("operator-session","operator",now)
	u,e=s.User(ctx,"operator");if e!=nil||u.FailedLogins!=0||u.LastLogin==nil{t.Fatalf("login metadata missing: %+v %v",u,e)}
	if e=s.ChangePassword(ctx,op,"operator","user-hash","new-hash",true,now);e!=nil{t.Fatal(e)}
	if _,e=s.AuthenticateSession(ctx,op.TokenHash,now);!errors.Is(e,ErrDenied){t.Fatal("password change did not revoke session")}
	events,e:=s.ListAudit(ctx,0,100);if e!=nil||len(events)<10{t.Fatalf("missing audit: %d %v",len(events),e)}
}

func TestSchema4HumanMigrationPreservesAdmin(t *testing.T){
	ctx:=context.Background()
	path:=filepath.Join(t.TempDir(),"db")
	s,e:=Open(ctx,path);if e!=nil{t.Fatal(e)}
	if e=s.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	// Reconstruct the Stage 3C schema exactly where it differs.
	dropSchema17ForTest(t,s)
	for _,stmt:=range []string{
		"DROP TABLE sessions",
		 "DROP TABLE worker_group_revisions", "DROP TABLE worker_groups", "DROP TABLE webdav_locks",
		"DROP TABLE webdav_properties",
		"DROP TABLE client_ssh_keys",
		"DROP TABLE file_mutation_journal",
		"DROP TABLE file_transfer_reservations",
		"DROP TABLE file_client_quota_usage",
		"DROP TABLE file_quota_usage",
		"DROP TABLE file_upload_sessions", 
		"DROP TABLE payload_crypto_grants",
  "DROP TABLE payload_crypto_usage",
  "DROP TABLE pipeline_drafts",
  "DROP TABLE pipeline_revisions",
  "DROP TABLE pipeline_heads",
  "DROP TABLE client_certificates",
		"DROP TABLE connectivity_managed",
		 "DROP TABLE vault_grants",
		"DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE vault_entries",
		"DROP TABLE vault_state",
		"DROP TABLE vault_keys",
		"ALTER TABLE vault_records DROP COLUMN created_at",
		"DROP TABLE client_credentials",
		"DROP TABLE access_policies",
		"DROP TABLE client_identities",
		"CREATE TABLE client_identities (id TEXT PRIMARY KEY,name TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)))",
		"CREATE TABLE client_credentials (id TEXT PRIMARY KEY,client_id TEXT NOT NULL REFERENCES client_identities(id),token_hash BLOB NOT NULL UNIQUE,expires_at TEXT,revoked_at TEXT)",
		"CREATE TABLE access_policies (id TEXT PRIMARY KEY,definition BLOB NOT NULL,revision INTEGER NOT NULL CHECK(revision>0))",
		"CREATE TABLE sessions(token_hash BLOB PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),expires_at TEXT NOT NULL,created_at TEXT NOT NULL)",
		"ALTER TABLE users DROP COLUMN last_login",
		"ALTER TABLE users DROP COLUMN failed_logins",
		"DROP INDEX audit_time",
		"DROP INDEX user_single_role",
		"DELETE FROM permissions",
		"DELETE FROM roles WHERE id<>'administrator'",
		"DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=5",
		"PRAGMA user_version=4",
		"INSERT INTO sessions VALUES ('old','admin-id','later','now')",
	}{if _,e=s.db.Exec(stmt);e!=nil{t.Fatal(e)}}
	if e=s.Close();e!=nil{t.Fatal(e)}
	s,e=Open(ctx,path);if e!=nil{t.Fatal(e)};defer s.Close()
	u,e:=s.User(ctx,"admin-id");if e!=nil||u.Role!=security.Administrator||!u.Enabled{t.Fatalf("admin lost: %+v %v",u,e)}
	if !s.Allow(ctx,security.Principal{Kind:security.Human,ID:"admin-id"},security.UserWrite){t.Fatal("admin permissions not seeded")}
	var n int
	if e=s.db.QueryRow("SELECT count(*) FROM sessions").Scan(&n);e!=nil||n!=0{t.Fatal("old sessions retained")}
	if e=s.Health(ctx);e!=nil{t.Fatal(e)}
}

func TestSessionsPersistAndAbsoluteExpiry(t *testing.T){
	ctx:=context.Background()
	path:=filepath.Join(t.TempDir(),"db")
	now:=time.Unix(1700000000,0)
	s,e:=Open(ctx,path);if e!=nil{t.Fatal(e)}
	if e=s.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	c,e:=s.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
	token:=[]byte("test-hash")
	if _,e=s.CompleteLogin(ctx,c,"session",token,now);e!=nil{t.Fatal(e)}
	if e=s.Close();e!=nil{t.Fatal(e)}
	s,e=Open(ctx,path);if e!=nil{t.Fatal(e)};defer s.Close()
	for i:=0;i<48;i++{
		if _,e=s.AuthenticateSession(ctx,token,now.Add(time.Duration(i)*15*time.Minute));e!=nil{t.Fatalf("session expired early at %d: %v",i,e)}
	}
	if _,e=s.AuthenticateSession(ctx,token,now.Add(SessionLifetime));!errors.Is(e,ErrDenied){t.Fatalf("absolute expiry not enforced: %v",e)}
}
