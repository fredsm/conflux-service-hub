package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

func TestConnectivitySchema7Migration(t *testing.T) {
	ctx:=context.Background()
	dbPath:=filepath.Join(t.TempDir(),"db")
	s,err:=Open(ctx,dbPath);if err!=nil{t.Fatal(err)}
	now:=time.Unix(1700000000,0)
	if err=s.BootstrapAdmin(ctx,"admin-id","admin","hash");err!=nil{t.Fatal(err)}
	c,err:=s.CredentialByName(ctx,"admin");if err!=nil{t.Fatal(err)}
	if _,err=s.CompleteLogin(ctx,c,"session",[]byte("session-hash"),now);err!=nil{t.Fatal(err)}
	legacy:=Resource{ID:"legacy",Name:"Legacy",Kind:"upstream",Settings:json.RawMessage(`{"opaque":"preserve-only"}`)}
	if err=s.PutResource(ctx,legacy);err!=nil{t.Fatal(err)}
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
		"DELETE FROM permissions WHERE permission LIKE 'management.connectivity.%'",
		"DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=8",
		"PRAGMA user_version=7",
	}{if _,err=s.db.Exec(stmt);err!=nil{t.Fatal(err)}}
	if err=s.Close();err!=nil{t.Fatal(err)}
	s,err=Open(ctx,dbPath);if err!=nil{t.Fatal(err)};defer s.Close()
	if err=s.Health(ctx);err!=nil{t.Fatal(err)}
	if _,err=s.AuthenticateSession(ctx,[]byte("session-hash"),now);err!=nil{t.Fatal(err)}
	if !s.Allow(ctx,security.Principal{Kind:security.Human,ID:"admin-id"},security.ConnectivityWrite){t.Fatal("new permission missing")}
	r,err:=s.Resource(ctx,"legacy");if err!=nil||string(r.Settings)!=string(legacy.Settings){t.Fatalf("legacy data lost: %+v %v",r,err)}
	rows,err:=s.ListConnectivity(ctx,"",100);if err!=nil||len(rows)!=0{t.Fatal("legacy opaque data entered managed registry")}
}

func TestConnectivityPersistenceAndDependencies(t *testing.T) {
	ctx:=context.Background()
	dbPath:=filepath.Join(t.TempDir(),"db")
	s,err:=Open(ctx,dbPath);if err!=nil{t.Fatal(err)}
	defer func(){s.Close()}()
	now:=time.Unix(1700000000,0)
	if err=s.BootstrapAdmin(ctx,"admin-id","admin","hash");err!=nil{t.Fatal(err)}
	c,err:=s.CredentialByName(ctx,"admin");if err!=nil{t.Fatal(err)}
	a:=SessionActor{UserID:c.UserID,TokenHash:[]byte("session-hash")}
	if _,err=s.CompleteLogin(ctx,c,"session",a.TokenHash,now);err!=nil{t.Fatal(err)}
	edge:=connectivity.Definition{ID:"edge",Name:"Edge",Kind:connectivity.ListenerKind,Configuration:connectivity.Configuration{Listener:&connectivity.Listener{Address:"0.0.0.0:9443",Protocol:"https"}}}
	r:=connectivity.Definition{ID:"maps-route",Name:"Maps",Kind:connectivity.RouteKind,Configuration:connectivity.Configuration{Route:&connectivity.Route{ListenerID:"edge",Host:"*",PathPrefix:"/maps",FluxID:"maps",Action:"read"}}}
	u:=connectivity.Definition{ID:"upstream",Name:"Origin",Kind:connectivity.UpstreamKind,Configuration:connectivity.Configuration{Upstream:&connectivity.Upstream{Origin:"https://origin.internal"}}}
	if _,err=s.PutConnectivity(ctx,a,r,0,now);!errors.Is(err,connectivity.ErrReference){t.Fatalf("orphan route: %v",err)}
	if _,err=s.PutConnectivity(ctx,SessionActor{},edge,0,now);!errors.Is(err,ErrDenied){t.Fatalf("missing identity: %v",err)}
	if _,err=s.PutConnectivity(ctx,a,edge,0,now.Add(6*time.Minute));!errors.Is(err,ErrReauthenticate){t.Fatalf("missing recent auth: %v",err)}
	for _,d:=range []connectivity.Definition{edge,r,u}{
		rec,err:=s.PutConnectivity(ctx,a,d,0,now);if err!=nil||rec.Revision!=1{t.Fatalf("put %s: %+v %v",d.ID,rec,err)}
	}
	if _,err=s.PutConnectivity(ctx,a,edge,0,now);!errors.Is(err,connectivity.ErrConflict){t.Fatalf("stale update accepted: %v",err)}
	conflict:=edge;conflict.ID="conflict";conflict.Configuration.Listener=&connectivity.Listener{Address:"127.0.0.1:9443",Protocol:"https"}
	if _,err=s.PutConnectivity(ctx,a,conflict,0,now);!errors.Is(err,connectivity.ErrConflict){t.Fatalf("socket conflict: %v",err)}
	if err=s.DeleteConnectivity(ctx,a,"edge",1,now);!errors.Is(err,connectivity.ErrConflict){t.Fatalf("deleted used listener: %v",err)}
	legacy:=Resource{ID:"legacy",Kind:"upstream",Name:"Legacy"}
	if err=s.PutResource(ctx,legacy);err!=nil{t.Fatal(err)}
	legacyCandidate:=u;legacyCandidate.ID="legacy"
	if _,err=s.PutConnectivity(ctx,a,legacyCandidate,0,now);!errors.Is(err,connectivity.ErrConflict){t.Fatalf("overwrote legacy: %v",err)}
	edge.Name="Updated edge"
	if rec,e:=s.PutConnectivity(ctx,a,edge,1,now);e!=nil||rec.Revision!=2{t.Fatalf("update: %+v %v",rec,e)}
	draft:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:"maps",Name:"Maps",Type:"cdn",Runtime:flux.Embedded,ResourceRefs:[]string{"upstream"}}
	if err=s.SaveDraft(ctx,draft,0);err!=nil{t.Fatal(err)}
	if err=s.DeleteConnectivity(ctx,a,"upstream",1,now);!errors.Is(err,connectivity.ErrConflict){t.Fatalf("deleted referenced resource: %v",err)}
	if err=s.Close();err!=nil{t.Fatal(err)}
	s,err=Open(ctx,dbPath);if err!=nil{t.Fatal(err)}
	saved,err:=s.Connectivity(ctx,"edge");if err!=nil||saved.Revision!=2||saved.Definition.Name!="Updated edge"{t.Fatalf("restart: %+v %v",saved,err)}
	items,err:=s.ListConnectivity(ctx,"edge",1);if err!=nil||len(items)!=1||items[0].Definition.ID!="maps-route"{t.Fatalf("pagination: %+v %v",items,err)}
	if err=s.DeleteConnectivity(ctx,a,"maps-route",1,now);err!=nil{t.Fatal(err)}
	if err=s.DeleteConnectivity(ctx,a,"edge",1,now);!errors.Is(err,connectivity.ErrConflict){t.Fatalf("stale delete: %v",err)}
	if err=s.DeleteConnectivity(ctx,a,"edge",2,now);err!=nil{t.Fatal(err)}
	if _,err=s.Resource(ctx,"edge");err==nil{t.Fatal("retired resource still resolvable")}
	if _,err=s.PutConnectivity(ctx,a,edge,0,now);!errors.Is(err,connectivity.ErrConflict){t.Fatalf("reused retired id: %v",err)}
	if err=s.PutResource(ctx,Resource{ID:"edge",Name:"Edge",Kind:"upstream"});err==nil{t.Fatal("legacy write reused retired id")}
	if _,err=s.Connectivity(ctx,"edge");!errors.Is(err,ErrNotFound){t.Fatalf("retired record exposed: %v",err)}
	var auditCount int
	if err=s.db.QueryRowContext(ctx,"SELECT count(*) FROM audit_events WHERE action IN ('connectivity.put','connectivity.delete') AND outcome='success'").Scan(&auditCount);err!=nil||auditCount!=6{t.Fatalf("configuration audit count %d %v",auditCount,err)}
}
