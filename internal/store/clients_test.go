package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

func TestClientLifecycleAndLivePolicy(t *testing.T){
	ctx:=context.Background();path:=filepath.Join(t.TempDir(),"db")
	s,e:=Open(ctx,path);if e!=nil{t.Fatal(e)}
	defer func(){s.Close()}()
	now:=time.Unix(1700000000,0)
	if e=s.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	c,e:=s.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
	a:=SessionActor{UserID:c.UserID,TokenHash:[]byte("human-session")}
	if _,e=s.CompleteLogin(ctx,c,"human-session",a.TokenHash,now);e!=nil{t.Fatal(e)}
	client,e:=s.CreateClient(ctx,a,"watch","CALLISTO","",now);if e!=nil||client.Enabled{t.Fatalf("unsafe initial client: %+v %v",client,e)}
	scope:=security.Scope{Resource:"management:system",Action:"read"}
	if _,e=s.IssueClientCredential(ctx,a,client.ID,"watch",time.Hour,now);!errors.Is(e,ErrClientConflict){t.Fatalf("disabled issue: %v",e)}
	enabled:=true
	if _,e=s.UpdateClient(ctx,a,client.ID,ClientUpdate{Enabled:&enabled},now);e!=nil{t.Fatal(e)}
	issued,e:=s.IssueClientCredential(ctx,a,client.ID,"watch",time.Hour,now);if e!=nil{t.Fatal(e)}
	hash,_:=security.ClientTokenHash(issued.Token)
	req:=security.AccessRequest{Scope:scope,Method:"GET"}
	check:=func(hash []byte,at time.Time,allowed bool,reason string){
		t.Helper();p,d,e:=s.AuthorizeClientToken(ctx,hash,req,at);if e!=nil||d.Allowed!=allowed||d.Reason!=reason{t.Fatalf("decision: %+v principal %+v err %v",d,p,e)}
		if allowed&&(p.Kind!=security.Client||p.ID!=client.ID){t.Fatalf("principal: %+v",p)}
	}
	check(hash,now,false,"no_matching_allow")
	allow:=fixturePolicyChange{ClientID:client.ID,Enabled:true,PolicyDefinition:security.PolicyDefinition{Name:"allow",Rules:[]security.Rule{{Effect:"allow",Scope:scope,Methods:[]string{"GET"}}}}}
	p,e:=putFixturePolicy(s,ctx,a,"allow-system",allow,now);if e!=nil||p.Revision!=1{t.Fatalf("policy: %+v %v",p,e)}
	check(hash,now,true,"explicit_allow")
	if _,e=putFixturePolicy(s,ctx,a,"allow-system",allow,now);!errors.Is(e,ErrClientConflict){t.Fatalf("stale update: %v",e)}
	deny:=fixturePolicyChange{ClientID:client.ID,Enabled:true,PolicyDefinition:security.PolicyDefinition{Name:"deny",Rules:[]security.Rule{{Effect:"deny",Scope:scope}}}}
	if _,e=putFixturePolicy(s,ctx,a,"deny-system",deny,now);e!=nil{t.Fatal(e)}
	check(hash,now,false,"explicit_deny")
	sim,e:=s.SimulateClientPolicy(ctx,a,ClientSimulation{ClientID:client.ID,CredentialID:issued.Credential.ID,AccessRequest:req},now)
	if e!=nil||sim.Allowed||!sim.CredentialChecked||sim.Reason!="explicit_deny"{t.Fatalf("simulation: %+v %v",sim,e)}
	if e=s.SetClientPolicy(ctx,a,client.ID,"deny-system",false,now);e!=nil{t.Fatal(e)}
	if e=s.DeletePolicy(ctx,a,"deny-system",1,now);e!=nil{t.Fatal(e)}
	check(hash,now,true,"explicit_allow")
	// Restart must preserve policy, credentials and last-use metadata.
	if e=s.Close();e!=nil{t.Fatal(e)}
	s,e=Open(ctx,path);if e!=nil{t.Fatal(e)}
	check(hash,now,true,"explicit_allow")
	client,e=s.Client(ctx,client.ID);if e!=nil||client.LastUsedAt==nil{t.Fatal("last use not persisted")}
	rotated,e:=s.RotateClientCredential(ctx,a,client.ID,issued.Credential.ID,time.Hour,false,now);if e!=nil{t.Fatal(e)}
	newHash,_:=security.ClientTokenHash(rotated.Token)
	check(hash,now,true,"explicit_allow");check(newHash,now,true,"explicit_allow")
	if e=s.RevokeClientCredential(ctx,a,client.ID,issued.Credential.ID,now);e!=nil{t.Fatal(e)}
	check(hash,now,false,"invalid_credential")
	check(newHash,now.Add(time.Hour),false,"invalid_credential")
	enabled=false
	if _,e=s.UpdateClient(ctx,a,client.ID,ClientUpdate{Enabled:&enabled},now);e!=nil{t.Fatal(e)}
	enabled=true
	if _,e=s.UpdateClient(ctx,a,client.ID,ClientUpdate{Enabled:&enabled},now);e!=nil{t.Fatal(e)}
	check(newHash,now,false,"invalid_credential")
	rows,e:=s.ListClientCredentials(ctx,client.ID,"",100);if e!=nil||len(rows)!=2||rows[0].RevokedAt==nil||rows[1].RevokedAt==nil{t.Fatalf("credential metadata: %+v %v",rows,e)}
}

func TestSchema5ClientMigrationPreservesHumanSession(t *testing.T){
	ctx:=context.Background();path:=filepath.Join(t.TempDir(),"db")
	s,e:=Open(ctx,path);if e!=nil{t.Fatal(e)}
	now:=time.Unix(1700000000,0)
	if e=s.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	c,e:=s.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
	token:=[]byte("human-session")
	if _,e=s.CompleteLogin(ctx,c,"human-session",token,now);e!=nil{t.Fatal(e)}
	dropSchema17ForTest(t,s)
	for _,stmt:=range []string{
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
		"CREATE TABLE client_identities(id TEXT PRIMARY KEY,name TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)))",
		"CREATE TABLE client_credentials(id TEXT PRIMARY KEY,client_id TEXT NOT NULL REFERENCES client_identities(id),token_hash BLOB NOT NULL UNIQUE,expires_at TEXT,revoked_at TEXT)",
		"CREATE TABLE access_policies(id TEXT PRIMARY KEY,definition BLOB NOT NULL,revision INTEGER NOT NULL CHECK(revision>0))",
		"INSERT INTO client_identities VALUES ('legacy','Legacy',1)",
		"INSERT INTO client_credentials VALUES ('placeholder','legacy',X'01',NULL,NULL)",
		"INSERT INTO access_policies VALUES ('placeholder','{}',1)",
		"DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=6",
		"PRAGMA user_version=5",
	}{if _,e=s.db.Exec(stmt);e!=nil{t.Fatal(e)}}
	if e=s.Close();e!=nil{t.Fatal(e)}
	s,e=Open(ctx,path);if e!=nil{t.Fatal(e)};defer s.Close()
	if _,e=s.AuthenticateSession(ctx,token,now);e!=nil{t.Fatalf("human session lost: %v",e)}
	if _,e=s.Client(ctx,"legacy");e!=nil{t.Fatalf("client identity lost: %v",e)}
	creds,e:=s.ListClientCredentials(ctx,"legacy","",100);if e!=nil||len(creds)!=0{t.Fatal("placeholder credential retained")}
	policies,e:=s.ListPolicies(ctx,"",100);if e!=nil||len(policies)!=0{t.Fatal("unvalidated placeholder policy active")}
	if e=s.Health(ctx);e!=nil{t.Fatal(e)}
}

func TestReusablePolicyAndExclusiveCredentials(t *testing.T) {
 ctx:=context.Background()
 s,e:=Open(ctx,filepath.Join(t.TempDir(),"db"));if e!=nil{t.Fatal(e)};defer s.Close()
 now:=time.Unix(1700000000,0)
 if e=s.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
 admin,e:=s.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
 a:=SessionActor{UserID:admin.UserID,TokenHash:[]byte("session")}
 if _,e=s.CompleteLogin(ctx,admin,"session",a.TokenHash,now);e!=nil{t.Fatal(e)}
 enabled:=true
 issue:=func(id string) IssuedCredential {
  t.Helper()
  if _,e=s.CreateClient(ctx,a,id,id,"",now);e!=nil{t.Fatal(e)}
  if _,e=s.UpdateClient(ctx,a,id,ClientUpdate{Enabled:&enabled},now);e!=nil{t.Fatal(e)}
  c,e:=s.IssueClientCredential(ctx,a,id,"key",time.Hour,now);if e!=nil{t.Fatal(e)};return c
 }
 first,second:=issue("first"),issue("second")
 extra,e:=s.IssueClientCredential(ctx,a,"first","extra",time.Hour,now);if e!=nil{t.Fatal(e)}
 req:=security.AccessRequest{Scope:security.Scope{Resource:"management:system",Action:"read"},Method:"GET"}
 check:=func(c IssuedCredential,want bool,reason string){
  t.Helper();hash,_:=security.ClientTokenHash(c.Token);p,d,e:=s.AuthorizeClientToken(ctx,hash,req,now)
  if e!=nil||d.Allowed!=want||d.Reason!=reason||(want&&p.ID!=c.Credential.ClientID){t.Fatalf("decision %+v principal %+v err %v",d,p,e)}
 }
 def:=security.PolicyDefinition{Name:"Shared",Rules:[]security.Rule{{Effect:"allow",Scope:req.Scope,Methods:[]string{"GET"}}}}
 p,e:=s.PutPolicy(ctx,a,"shared",PolicyChange{Enabled:true,PolicyDefinition:def},now);if e!=nil||p.AssignedClients!=0{t.Fatal(p,e)}
 check(first,false,"no_matching_allow")
 for _,id:=range []string{"first","second"}{if e=s.SetClientPolicy(ctx,a,id,"shared",true,now);e!=nil{t.Fatal(e)}}
 p,e=s.Policy(ctx,"shared");if e!=nil||p.AssignedClients!=2{t.Fatal(p,e)}
 check(first,true,"explicit_allow");check(second,true,"explicit_allow");check(extra,true,"explicit_allow")
 if e=s.DeletePolicy(ctx,a,"shared",1,now);!errors.Is(e,ErrClientConflict){t.Fatal("assigned policy deleted",e)}
 if _,e=s.RotateClientCredential(ctx,a,"second",first.Credential.ID,time.Hour,false,now);e==nil{t.Fatal("cross-client rotation allowed")}
 if e=s.RevokeClientCredential(ctx,a,"second",first.Credential.ID,now);e==nil{t.Fatal("cross-client revocation allowed")}
 if e=s.SetClientPolicy(ctx,a,"first","shared",false,now);e!=nil{t.Fatal(e)}
 check(first,false,"no_matching_allow");check(extra,false,"no_matching_allow");check(second,true,"explicit_allow")
 // Legacy scoped tokens never inherit the broader permissions of an authentication-only credential.
 if _,e=s.db.Exec("UPDATE client_credentials SET scopes=? WHERE id=?",[]byte(`[{"resource":"management:system","action":"read"}]`),second.Credential.ID);e!=nil{t.Fatal(e)}
 check(second,false,"invalid_credential")
}
