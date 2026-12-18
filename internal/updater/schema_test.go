package updater

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/schema"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

type migratingService struct {
	database string
	running bool
	fail bool
}

func (s *migratingService) Stop(context.Context) error {s.running=false;return nil}
func (s *migratingService) Start(ctx context.Context) error {
	db,e:=store.Open(ctx,s.database);if e!=nil{return e};if e=db.Close();e!=nil{return e}
	s.running=true
	return nil
}
func (s *migratingService) Healthy(_ context.Context,version string) error {
	if !s.running||s.fail&&version=="v1.1.0"{return errors.New("unhealthy")}
	return nil
}

func TestSchemaUpgradePreservesBackupAndDoesNotDowngrade(t *testing.T) {
	for _,fail:=range []bool{false,true}{
		t.Run(map[bool]string{true:"failed candidate",false:"healthy candidate"}[fail],func(t *testing.T){
			ctx:=context.Background()
			root,state:=t.TempDir(),t.TempDir()
			for _,d:=range []string{"backups","updates"}{if e:=os.Mkdir(filepath.Join(state,d),0700);e!=nil{t.Fatal(e)}}
			for _,v:=range []string{"v1.0.0","v1.1.0"}{
				d:=filepath.Join(root,"releases",v);if e:=os.MkdirAll(d,0755);e!=nil{t.Fatal(e)}
				if e:=os.WriteFile(filepath.Join(d,"conflux"),[]byte(v),0755);e!=nil{t.Fatal(e)}
			}
			if e:=switchRelease(root,"v1.0.0");e!=nil{t.Fatal(e)}
			path:=filepath.Join(state,"live.db")
			db,e:=store.Open(ctx,path);if e!=nil{t.Fatal(e)};if e=db.Close();e!=nil{t.Fatal(e)}
			// Reconstruct the actual pre-migration table set and version.
			legacy,e:=sql.Open("sqlite",path);if e!=nil{t.Fatal(e)}
			for _,table:=range []string{"worker_group_revisions","worker_groups","webdav_locks","webdav_properties","client_ssh_keys","file_mutation_journal","file_transfer_reservations","file_client_quota_usage","file_quota_usage","file_upload_sessions", "payload_crypto_grants","payload_crypto_usage","pipeline_drafts","pipeline_revisions","pipeline_heads","client_certificates","connectivity_managed","vault_grants","vault_entries","vault_state","vault_keys","sessions","client_credentials","client_identities","user_roles","permissions","roles","users","access_policies","vault_records","audit_events"}{
				if _,e=legacy.Exec("DROP TABLE "+table);e!=nil{t.Fatal(e)}
			}
			if _,e=legacy.Exec("DELETE FROM schema_migrations WHERE version>=4; PRAGMA user_version=3; INSERT INTO platform_settings VALUES ('legacy','retained')");e!=nil{t.Fatal(e)}
			if e=legacy.Close();e!=nil{t.Fatal(e)}
			svc:=&migratingService{database:path,running:true,fail:fail}
			e=ActivateSchema(ctx,root,state,path,"v1.1.0",schema.Current,svc)
			if (e!=nil)!=fail{t.Fatalf("activate: %v",e)}
			h,e:=ReadHistory(root,state);if e!=nil||h.Pending==nil{t.Fatalf("history: %+v %v",h,e)}
			if h.Pending.PreviousSchema!=schema.Legacy||h.Pending.NextSchema!=schema.Current{t.Fatalf("missing schema journal: %+v",h.Pending)}
			old,e:=inspect(ctx,h.Pending.Backup);if e!=nil||old!=schema.Legacy{t.Fatalf("backup schema: %d %v",old,e)}
			current,e:=inspect(ctx,path);if e!=nil||current!=schema.Current{t.Fatalf("live schema: %d %v",current,e)}
			if fail {
				if svc.running||h.Current!="v1.1.0"{t.Fatal("unsafe rollback after migration")}
				if e=Recover(ctx,root,state,path,svc);e==nil||svc.running{t.Fatal("unsafe recovery")}
			} else if !svc.running||h.Pending.Phase!="committed"{t.Fatal("upgrade not committed")}
		})
	}
}
