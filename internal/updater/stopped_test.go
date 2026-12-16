package updater

import (
 "context"
 "database/sql"
 "os"
 "path/filepath"
 "testing"
 "github.com/fredsm/conflux-service-hub/internal/store"
)

func TestStoppedBackupIncludesWAL(t *testing.T){
 ctx:=context.Background()
 dir:=t.TempDir();source:=filepath.Join(dir,"source.db")
 s,e:=store.Open(ctx,source);if e!=nil{t.Fatal(e)};defer s.Close()
 // Keep a connection open to retain WAL bytes, but do not write during the copy.
 db,e:=sql.Open("sqlite",source);if e!=nil{t.Fatal(e)};defer db.Close()
 if _,e=db.Exec("PRAGMA wal_autocheckpoint=0");e!=nil{t.Fatal(e)}
 if _,e=db.Exec("INSERT INTO platform_settings(key,value) VALUES ('test','persisted')");e!=nil{t.Fatal(e)}
 info,e:=os.Stat(source+"-wal");if e!=nil||info.Size()==0{t.Fatalf("WAL not present: %v",e)}
 target:=filepath.Join(dir,"backup.db")
 if e=backupStopped(ctx,source,target);e!=nil{t.Fatal(e)}
 snapshot,e:=sql.Open("sqlite",target);if e!=nil{t.Fatal(e)};defer snapshot.Close()
 var value string
 if e=snapshot.QueryRow("SELECT value FROM platform_settings WHERE key='test'").Scan(&value);e!=nil||value!="persisted"{t.Fatalf("missing WAL data: %q %v",value,e)}
}
