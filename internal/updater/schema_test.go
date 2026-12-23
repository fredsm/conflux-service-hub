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
	db,e:=store.OpenExisting(ctx,s.database);if e!=nil{return e};if e=db.Close();e!=nil{return e}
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
			// Construct schema 3 directly, not by downgrading the current schema.
			// Newer tables and columns must never leak into the legacy backup.
			if e:=os.WriteFile(path,nil,0600);e!=nil{t.Fatal(e)}
			legacy,e:=sql.Open("sqlite",path);if e!=nil{t.Fatal(e)}
			if _,e=legacy.Exec(`
CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
INSERT INTO schema_migrations VALUES (1,'legacy'),(2,'legacy'),(3,'legacy');
CREATE TABLE platform_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO platform_settings VALUES ('legacy','retained');
CREATE TABLE fluxes (id TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision > 0), definition BLOB NOT NULL);
CREATE TABLE flux_revisions (flux_id TEXT NOT NULL, revision INTEGER NOT NULL, definition BLOB NOT NULL, PRIMARY KEY(flux_id,revision), FOREIGN KEY(flux_id) REFERENCES fluxes(id));
CREATE TABLE flux_drafts (id TEXT PRIMARY KEY, base_revision INTEGER NOT NULL, definition BLOB NOT NULL);
CREATE TABLE resources (id TEXT PRIMARY KEY, definition BLOB NOT NULL);
PRAGMA user_version=3;`);e!=nil{legacy.Close();t.Fatal(e)}
			if e=legacy.Close();e!=nil{t.Fatal(e)}
			svc:=&migratingService{database:path,running:true,fail:fail}
			e=activateManifest(ctx,root,state,path,Manifest{Version:"v1.1.0",Schema:schema.Current,UpdateProtocol:1,MigrationProtocol:1,MinimumSourceSchema:3},svc,func(context.Context,string,string,Manifest)error{return nil},func(ctx context.Context,root,database,backup string,m Manifest,source int)(string,func(),error){
                work:=t.TempDir()
                // testing.TempDir may use the process umask; the migration contract requires exactly 0700.
                if e:=os.Chmod(work,0700);e!=nil{return "",func(){},e}
                candidate:=filepath.Join(work,"conflux.db")
                raw,e:=os.ReadFile(backup);if e!=nil{return "",func(){},e};if e=os.WriteFile(candidate,raw,0600);e!=nil{return "",func(){},e}
                _,e=store.RunMigration(ctx,work,"migrate",source);return candidate,func(){},e
            },"")
			if (e!=nil)!=fail{t.Fatalf("activate: %v",e)}
			h,e:=ReadHistory(root,state);if e!=nil||h.Pending==nil{t.Fatalf("history: %+v %v",h,e)}
			if h.Pending.PreviousSchema!=schema.Legacy||h.Pending.NextSchema!=schema.Current{t.Fatalf("missing schema journal: %+v",h.Pending)}
			old,e:=inspect(ctx,h.Pending.Backup);if e!=nil||old!=schema.Legacy{t.Fatalf("backup schema: %d %v",old,e)}
			current,e:=inspect(ctx,path);if e!=nil||current!=schema.Current{t.Fatalf("live schema: %d %v",current,e)}
			// Both the pre-migration snapshot and migrated live database retain data.
			for _,p:=range []string{h.Pending.Backup,path}{
				check,e:=sql.Open("sqlite",p);if e!=nil{t.Fatal(e)}
				var value string
				e=check.QueryRow("SELECT value FROM platform_settings WHERE key='legacy'").Scan(&value)
				closeErr:=check.Close()
				if e!=nil||closeErr!=nil||value!="retained"{t.Fatalf("legacy configuration in %s: %q %v %v",p,value,e,closeErr)}
			}
			if fail {
				if svc.running||h.Current!="v1.1.0"{t.Fatal("unsafe rollback after migration")}
				if e=Recover(ctx,root,state,path,svc);e==nil||svc.running{t.Fatal("unsafe recovery")}
			} else if !svc.running||h.Pending.Phase!="committed"{t.Fatal("upgrade not committed")}
		})
	}
}
