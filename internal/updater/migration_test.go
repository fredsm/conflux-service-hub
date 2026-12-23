package updater

import (
 "context"
 "database/sql"
 "os"
 "path/filepath"
 "testing"
)

func TestProtocolCompatibility(t *testing.T){
 m:=Manifest{Schema:27,UpdateProtocol:1,MigrationProtocol:1,MinimumSourceSchema:3}
 if e:=compatible(m,26);e!=nil{t.Fatal(e)}
 if e:=compatible(m,27);e!=nil{t.Fatal(e)}
 for _,v:=range []int{2,28}{if compatible(m,v)==nil{t.Fatal("accepted incompatible source",v)}}
 if compatible(Manifest{Schema:27},26)==nil{t.Fatal("legacy cross-schema accepted")}
 m.MigrationProtocol=2;if compatible(m,26)==nil{t.Fatal("unknown protocol accepted")}
}
func TestMigrationReport(t *testing.T){
 r:=migrationReport{Protocol:1,Action:"migrate",Source:25,Target:27,Steps:[]int{26,27},Integrity:true,Preservation:true,Keys:true}
 if e:=checkMigrationReport(r,"migrate",25,27);e!=nil{t.Fatal(e)}
 r.Steps[0]=27;if checkMigrationReport(r,"migrate",25,27)==nil{t.Fatal("invalid step order accepted")}
 r.Steps[0]=26;r.Preservation=false;if checkMigrationReport(r,"migrate",25,27)==nil{t.Fatal("missing preservation accepted")}
}
func TestInterruptedPromotionRestoresBeforeWriteFence(t *testing.T){
 ctx:=context.Background();root,state:=t.TempDir(),t.TempDir()
 for _,d:=range []string{"backups","updates"}{if e:=os.Mkdir(filepath.Join(state,d),0700);e!=nil{t.Fatal(e)}}
 for _,v:=range []string{"v1.0.0","v1.1.0"}{d:=filepath.Join(root,"releases",v);if e:=os.MkdirAll(d,0755);e!=nil{t.Fatal(e)};if e:=os.WriteFile(filepath.Join(d,"conflux"),[]byte(v),0755);e!=nil{t.Fatal(e)}}
 if e:=switchRelease(root,"v1.0.0");e!=nil{t.Fatal(e)}
 db:=filepath.Join(state,"live.db");backup:=filepath.Join(state,"backups","source.db");candidate:=filepath.Join(state,"candidate.db")
 for p,v:=range map[string]string{db:"3",candidate:"4"}{
  d,e:=sql.Open("sqlite",p);if e!=nil{t.Fatal(e)};if _,e=d.Exec("CREATE TABLE retained(v TEXT); INSERT INTO retained VALUES ('original'); PRAGMA user_version="+v);e!=nil{t.Fatal(e)};if e=d.Close();e!=nil{t.Fatal(e)}
 }
 if e:=backupStopped(ctx,db,backup);e!=nil{t.Fatal(e)}
 st,e:=ownedFile(db);if e!=nil{t.Fatal(e)}
 boot,e:=os.ReadFile("/proc/sys/kernel/random/boot_id");if e!=nil{t.Fatal(e)}
 tx:=Transaction{Database:db,Previous:"v1.0.0",Next:"v1.1.0",Backup:backup,Phase:"database-switching",Promotion:true,PreviousSchema:3,NextSchema:4,DatabaseUID:int(st.Uid),DatabaseGID:int(st.Gid),BootID:string(boot)}
 if e=saveTransaction(filepath.Join(state,"transaction.json"),tx);e!=nil{t.Fatal(e)}
 if e=replaceStoppedDatabase(db,candidate,tx.DatabaseUID,tx.DatabaseGID);e!=nil{t.Fatal(e)}
 if e=Recover(ctx,root,state,db,fakeService{});e!=nil{t.Fatal(e)}
 if v,e:=inspect(ctx,db);e!=nil||v!=3{t.Fatalf("schema %d %v",v,e)}
 if v,e:=inspect(ctx,backup);e!=nil||v!=3{t.Fatalf("backup schema %d %v",v,e)}
}
