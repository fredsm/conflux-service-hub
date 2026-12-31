package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/testutil"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestMTLSCertificateAdmissionAndLiveRevocation(t *testing.T){
	ctx:=context.Background();path:=filepath.Join(t.TempDir(),"db")
	now:=time.Now().Truncate(time.Second)
	s,e:=Open(ctx,path);if e!=nil{t.Fatal(e)};defer s.Close()
	v,e:=OpenVault(ctx,s,vault.NewKeyring(vault.DefaultKeyDir(path)),now);if e!=nil{t.Fatal(e)}
	if e=s.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	cred,e:=s.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
	a:=SessionActor{UserID:cred.UserID,TokenHash:[]byte("admin-session")}
	if _,e=s.CompleteLogin(ctx,cred,"session",a.TokenHash,now);e!=nil{t.Fatal(e)}
	ca:=testutil.NewCA(t,now,"Private CA")
	sc,sk:=ca.Issue(t,now,x509.ExtKeyUsageServerAuth,"127.0.0.1",now.Add(time.Hour))
	cc,ck:=ca.Issue(t,now,x509.ExtKeyUsageClientAuth,"watch.internal",now.Add(time.Hour))
	create:=func(id,kind string,raw []byte){
		t.Helper();defer clear(raw)
		if _,e:=v.Create(ctx,a,VaultCreate{ID:id,Type:kind,Name:id,Value:raw},now);e!=nil{t.Fatal(e)}
	}
	create("ca","certificate",testutil.StringJSON(t,ca.PEM))
	create("server-pair","tls-keypair",testutil.PairJSON(t,sc,sk))
	create("client-pair","tls-keypair",testutil.PairJSON(t,cc,ck))
	put:=func(d connectivity.Definition){t.Helper();if _,e:=v.PutConnectivity(ctx,a,d,0,now);e!=nil{t.Fatalf("put %s: %v",d.ID,e)}}
	put(connectivity.Definition{ID:"trust",Name:"Private trust",Kind:connectivity.TrustKind,Configuration:connectivity.Configuration{Trust:&connectivity.TrustProfile{Mode:"custom",Authorities:[]connectivity.VaultVersionRef{{Ref:"vault://ca",Version:1}}}}})
	profile:=func(id,material,usage string,names []string){put(connectivity.Definition{ID:id,Name:id,Kind:connectivity.CertificateKind,Configuration:connectivity.Configuration{Certificate:&connectivity.CertificateProfile{Material:connectivity.VaultVersionRef{Ref:material,Version:1},TrustProfileID:"trust",Usage:usage,Names:names}}})}
	profile("server-cert","vault://server-pair","server",[]string{"127.0.0.1"})
	profile("client-cert","vault://client-pair","client",nil)
	client,e:=s.CreateClient(ctx,a,"watch","Watch","",now);if e!=nil{t.Fatal(e)}
	on:=true;if _,e=s.UpdateClient(ctx,a,client.ID,ClientUpdate{Enabled:&on},now);e!=nil{t.Fatal(e)}
	scope:=security.Scope{Resource:"flux:maps",Action:"read"}
	enroll:=ClientCertificateEnrollment{Label:"watch",TrustProfileID:"trust",CertificatePEM:cc}
	request:=security.AccessRequest{Scope:scope,Method:"GET"}
	srv:=httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if r.TLS==nil{w.WriteHeader(401);return}
		_,d,e:=v.AuthorizeMTLS(r.Context(),"edge",*r.TLS,request,time.Now())
		if e!=nil{w.WriteHeader(500);return};if !d.Allowed{w.WriteHeader(403);return}
		w.WriteHeader(200)
	}))
	address:=srv.Listener.Addr().String()
	put(connectivity.Definition{ID:"edge",Name:"Edge",Kind:connectivity.ListenerKind,Configuration:connectivity.Configuration{Listener:&connectivity.Listener{Address:address,Protocol:"https",CertificateProfileID:"server-cert",ClientTrustProfileID:"trust"}}})
	put(connectivity.Definition{ID:"up",Name:"Upstream",Kind:connectivity.UpstreamKind,Configuration:connectivity.Configuration{Upstream:&connectivity.Upstream{Origin:"https://"+address,TrustProfileID:"trust",ClientCertificateProfileID:"client-cert",AllowedCIDRs:[]string{"127.0.0.1/32"},AllowLoopback:true}}})
	srv.TLS,e=v.BuildInboundTLS(ctx,"edge",now);if e!=nil{t.Fatal(e)};srv.StartTLS();defer srv.Close()
	up,e:=v.BuildUpstreamClient(ctx,"up",nil,now);if e!=nil{t.Fatal(e)};defer up.CloseIdleConnections()
	check:=func(want int){t.Helper();r,e:=up.Get(srv.URL);if e!=nil{t.Fatal(e)};r.Body.Close();if r.StatusCode!=want{t.Fatalf("status %d want %d",r.StatusCode,want)}}
	check(403) // CA trust is not client authorization.
	bad:=enroll;bad.TrustProfileID="missing"
	if _,e=v.EnrollClientCertificate(ctx,a,client.ID,bad,time.Hour,now);!errors.Is(e,ErrClientInvalid){t.Fatalf("invalid trust: %v",e)}
	bound,e:=v.EnrollClientCertificate(ctx,a,client.ID,enroll,time.Hour,now);if e!=nil{t.Fatal(e)}
	check(403) // enrollment without an allow policy is insufficient.
	if _,e=putFixturePolicy(s,ctx,a,"allow",fixturePolicyChange{ClientID:client.ID,Enabled:true,PolicyDefinition:security.PolicyDefinition{Name:"Allow maps",Rules:[]security.Rule{{Effect:"allow",Scope:scope,Methods:[]string{"GET"}}}}},now);e!=nil{t.Fatal(e)}
	check(200)
	_,decision,e:=v.AuthorizeMTLS(ctx,"edge",tls.ConnectionState{},request,now);if e!=nil||decision.Allowed{t.Fatal("accepted fabricated empty TLS state")}
	if _,e=putFixturePolicy(s,ctx,a,"deny",fixturePolicyChange{ClientID:client.ID,Enabled:true,PolicyDefinition:security.PolicyDefinition{Name:"Deny maps",Rules:[]security.Rule{{Effect:"deny",Scope:scope}}}},now);e!=nil{t.Fatal(e)}
	check(403)
	if e=s.SetClientPolicy(ctx,a,client.ID,"deny",false,now);e!=nil{t.Fatal(e)}
	if e=s.DeletePolicy(ctx,a,"deny",1,now);e!=nil{t.Fatal(e)}
	check(200)
	rows,e:=s.ListClientCertificates(ctx,client.ID,"",100);if e!=nil||len(rows)!=1||rows[0].LastUsedAt==nil{t.Fatalf("metadata: %+v %v",rows,e)}
	if e=s.RevokeClientCertificate(ctx,a,client.ID,bound.Fingerprint,now);e!=nil{t.Fatal(e)}
	check(403) // even a previously authenticated keepalive connection.
	if _,e=v.EnrollClientCertificate(ctx,a,client.ID,enroll,time.Hour,now);!errors.Is(e,ErrClientConflict){t.Fatalf("revoked certificate reused: %v",e)}
}

func TestSchema9CertificateMigration(t *testing.T){
	ctx:=context.Background();path:=filepath.Join(t.TempDir(),"db");now:=time.Now()
	s,e:=Open(ctx,path);if e!=nil{t.Fatal(e)}
	if e=s.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	c,e:=s.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
	a:=SessionActor{UserID:c.UserID,TokenHash:[]byte("admin-session")}
	if _,e=s.CompleteLogin(ctx,c,"session",a.TokenHash,now);e!=nil{t.Fatal(e)}
	if _,e=s.CreateClient(ctx,a,"watch","Watch","",now);e!=nil{t.Fatal(e)}
	dropSchema17ForTest(t,s)
	if _,e=s.db.Exec("DROP TABLE worker_group_revisions; DROP TABLE worker_groups; DROP TABLE webdav_locks; DROP TABLE webdav_properties; DROP TABLE client_ssh_keys; DROP TABLE file_mutation_journal; DROP TABLE file_transfer_reservations; DROP TABLE file_client_quota_usage; DROP TABLE file_quota_usage; DROP TABLE file_upload_sessions; DROP TABLE payload_crypto_grants; DROP TABLE payload_crypto_usage; DROP TABLE pipeline_drafts; DROP TABLE pipeline_revisions; DROP TABLE pipeline_heads; DROP TABLE client_certificates; DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=10; PRAGMA user_version=9");e!=nil{t.Fatal(e)}
	if e=s.Close();e!=nil{t.Fatal(e)}
	s,e=Open(ctx,path);if e!=nil{t.Fatal(e)};defer s.Close()
	if e=s.Health(ctx);e!=nil{t.Fatal(e)}
	if _,e=s.AuthenticateSession(ctx,a.TokenHash,now);e!=nil{t.Fatal(e)}
	if rows,e:=s.ListClientCertificates(ctx,"watch","",100);e!=nil||len(rows)!=0{t.Fatalf("migration: %+v %v",rows,e)}
}

func TestSchema10ListenerMigrationRemainsDisabled(t *testing.T){
	ctx:=context.Background();path:=filepath.Join(t.TempDir(),"db");now:=time.Now()
	s,e:=Open(ctx,path);if e!=nil{t.Fatal(e)}
	if e=s.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	cred,e:=s.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
	a:=SessionActor{UserID:cred.UserID,TokenHash:[]byte("admin-session")}
	if _,e=s.CompleteLogin(ctx,cred,"session",a.TokenHash,now);e!=nil{t.Fatal(e)}
	legacy:=connectivity.Definition{ID:"legacy-http",Name:"Legacy",Kind:connectivity.ListenerKind,Configuration:connectivity.Configuration{Listener:&connectivity.Listener{Address:"127.0.0.1:9443",Protocol:"http"}}}
	if _,e=s.PutConnectivity(ctx,a,legacy,0,now);e!=nil{t.Fatal(e)}
	dropSchema17ForTest(t,s)
	if _,e=s.db.Exec("DROP TABLE worker_group_revisions; DROP TABLE worker_groups; DROP TABLE webdav_locks; DROP TABLE webdav_properties; DROP TABLE client_ssh_keys; DROP TABLE file_mutation_journal; DROP TABLE file_transfer_reservations; DROP TABLE file_client_quota_usage; DROP TABLE file_quota_usage; DROP TABLE file_upload_sessions; DROP TABLE payload_crypto_grants; DROP TABLE payload_crypto_usage; DROP TABLE pipeline_drafts; DROP TABLE pipeline_revisions; DROP TABLE pipeline_heads; DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=11; PRAGMA user_version=10");e!=nil{t.Fatal(e)}
	if e=s.Close();e!=nil{t.Fatal(e)}
	s,e=Open(ctx,path);if e!=nil{t.Fatal(e)};defer s.Close()
	if e=s.Health(ctx);e!=nil{t.Fatal(e)}
	r,e:=s.Connectivity(ctx,legacy.ID);if e!=nil||r.Definition.Listener.Enabled||r.Revision!=1{t.Fatalf("legacy listener: %+v %v",r,e)}
}
