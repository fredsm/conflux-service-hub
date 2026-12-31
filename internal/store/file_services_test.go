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
)

func TestSchema15FileServiceFoundation(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "db")
	s, err := Open(ctx, dbPath)
	if err != nil { t.Fatal(err) }
	now := time.Unix(1700000000,0)
	if err = s.BootstrapAdmin(ctx,"admin-id","admin","hash"); err != nil { t.Fatal(err) }
	admin, err := s.CredentialByName(ctx,"admin")
	if err != nil { t.Fatal(err) }
	a := SessionActor{UserID:admin.UserID,TokenHash:[]byte("session-hash")}
	if _,err = s.CompleteLogin(ctx,admin,"session",a.TokenHash,now); err != nil { t.Fatal(err) }
	root := connectivity.Definition{ID:"files-root",Name:"Root",Kind:connectivity.StorageKind,Configuration:connectivity.Configuration{Storage:&connectivity.Storage{Root:"/srv/nonexistent-test-files",Writable:true}}}
	if _,err = s.PutConnectivity(ctx,a,root,0,now); err != nil { t.Fatal(err) }
	if _,err = s.CreateClient(ctx,a,"watch","Watch","",now); err != nil { t.Fatal(err) }
	// Reconstruct schema 14, including its existing resource and identity data.
	dropSchema17ForTest(t,s)
	if _,err = s.db.Exec(`DROP TABLE worker_group_revisions; DROP TABLE worker_groups; DROP TABLE webdav_locks; DROP TABLE webdav_properties; DROP TABLE client_ssh_keys;
		DROP TABLE file_mutation_journal; DROP TABLE file_transfer_reservations; DROP TABLE file_client_quota_usage;
		DROP TABLE file_quota_usage; DROP TABLE file_upload_sessions;
		DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=15; PRAGMA user_version=14`); err != nil { t.Fatal(err) }
	if err = s.Close(); err != nil { t.Fatal(err) }
	s, err = Open(ctx,dbPath)
	if err != nil { t.Fatal(err) }
	defer s.Close()
	if err = s.Health(ctx); err != nil { t.Fatal(err) }
	for _,table := range []string{"file_upload_sessions","file_transfer_reservations","file_quota_usage","file_client_quota_usage","file_mutation_journal","client_ssh_keys","webdav_properties","webdav_locks"} {
		var count int
		if err = s.db.QueryRow("SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 0 { t.Fatalf("%s: %d %v",table,count,err) }
	}
	if rec,err := s.Connectivity(ctx,root.ID); err != nil || rec.Revision != 1 || !rec.Definition.Storage.Writable { t.Fatalf("root lost: %+v %v",rec,err) }
	if _,err = s.Client(ctx,"watch"); err != nil { t.Fatal(err) }
	share := connectivity.Definition{ID:"maps-share",Name:"Maps",Kind:connectivity.FileShareKind,Configuration:connectivity.Configuration{FileShare:&connectivity.FileShare{
		StorageID:root.ID,Prefix:"maps",Writable:true,Quota:connectivity.FileQuota{MaxBytes:1<<30,MaxFiles:100,MaxPendingBytes:128<<20},
		Grants:[]connectivity.FileGrant{{ClientID:"watch",Effect:"allow",Operations:[]string{connectivity.FileList,connectivity.FileRead,connectivity.FileCreate}}},
	}}}
	if _,err = s.PutConnectivity(ctx,SessionActor{},share,0,now); !errors.Is(err,ErrDenied) { t.Fatalf("anonymous share: %v",err) }
	share.FileShare.Grants[0].ClientID = "missing"
	if _,err = s.PutConnectivity(ctx,a,share,0,now); !errors.Is(err,connectivity.ErrReference) { t.Fatalf("unknown client: %v",err) }
	share.FileShare.Grants[0].ClientID = "watch"
	if _,err = s.PutConnectivity(ctx,a,share,0,now); err != nil { t.Fatal(err) }
	if err = s.DeleteConnectivity(ctx,a,root.ID,1,now); !errors.Is(err,connectivity.ErrConflict) { t.Fatalf("deleted referenced storage: %v",err) }
	d := flux.Definition{APIVersion:"conflux/v1alpha1",ID:"files",Name:"Files",Type:flux.FileServiceType,Runtime:flux.Embedded,Enabled:true,
		ResourceRefs:[]string{share.ID},Settings:json.RawMessage(`{"share_id":"maps-share","operations":["read","create"]}`)}
	draft,err := s.SaveManagedDraft(ctx,a,d,0,"",now)
	if err != nil { t.Fatal(err) }
	p,err := s.ValidateFileConfiguration(ctx,d)
	if err != nil || p.ShareRevision != 1 || p.StorageRevision != 1 { t.Fatalf("configuration: %+v %v",p,err) }
	if _,err = s.SaveFlux(ctx,d,0); !errors.Is(err,flux.ErrFileSettings) { t.Fatalf("enabled before runtime: %v",err) }
	if err = s.DeleteConnectivity(ctx,a,share.ID,1,now); !errors.Is(err,connectivity.ErrConflict) { t.Fatalf("deleted draft share: %v",err) }
	bad := d
	bad.ResourceRefs = []string{root.ID}
	bad.Settings = json.RawMessage(`{"share_id":"files-root","operations":["read"]}`)
	if _,err = s.SaveManagedDraft(ctx,a,bad,0,draft.Token,now); !errors.Is(err,connectivity.ErrReference) { t.Fatalf("wrong resource: %v",err) }
	bad = d
	bad.Settings = json.RawMessage(`{"share_id":"maps-share","operations":["create"],"max_file_bytes":268435456}`)
	if _,err = s.SaveManagedDraft(ctx,a,bad,0,draft.Token,now); !errors.Is(err,flux.ErrFileSettings) { t.Fatalf("quota overflow: %v",err) }
	share.Name = "Updated maps"
	if _,err = s.PutConnectivity(ctx,a,share,1,now); err != nil { t.Fatal(err) }
	p,err = s.ValidateFileConfiguration(ctx,d)
	if err != nil || p.ShareRevision != 2 { t.Fatalf("revision not refreshed: %+v %v",p,err) }
	// Credential and quota rows remain empty. No file I/O or transfer took place.
	var count int
	if err = s.db.QueryRow("SELECT count(*) FROM file_upload_sessions").Scan(&count); err != nil || count != 0 { t.Fatalf("unexpected transfer: %d %v",count,err) }
}

func TestSchema15MigrationRollsBackOnConflict(t *testing.T) {
	ctx := context.Background()
	s,err := Open(ctx,filepath.Join(t.TempDir(),"db"))
	if err != nil { t.Fatal(err) }
	defer s.Close()
	dropSchema17ForTest(t,s)
	if _,err = s.db.Exec(`DROP TABLE worker_group_revisions; DROP TABLE worker_groups; DROP TABLE file_mutation_journal; DROP TABLE file_transfer_reservations; DROP TABLE file_client_quota_usage;
		DROP TABLE file_quota_usage; DROP TABLE file_upload_sessions; DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=15; PRAGMA user_version=14`); err != nil { t.Fatal(err) }
	// The pre-existing SSH table makes the migration fail after earlier DDL.
	if err = s.migrate(ctx); err == nil { t.Fatal("expected schema conflict") }
	var v,n int
	if err = s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 14 { t.Fatalf("version %d %v",v,err) }
	if err = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='file_upload_sessions'").Scan(&n); err != nil || n != 0 { t.Fatalf("partial migration %d %v",n,err) }
}
