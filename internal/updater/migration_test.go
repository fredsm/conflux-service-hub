package updater

import (
 "context"
 "database/sql"
 "errors"
 "slices"
 "strings"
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

func TestMigrationSandboxOptions(t *testing.T){
 for _,action:=range []string{"capabilities","plan","migrate","validate"}{
  args:=migrationUnitOptions("fixture","/opt/conflux/releases/v1.1.0/conflux-migrator","/opt/conflux/migration-work/stage-test",action,26)
  for _,required:=range []string{"--property=TemporaryFileSystem=/run:ro","--property=RestrictAddressFamilies=AF_UNIX","--property=InaccessiblePaths=/var/lib/conflux /var/lib/conflux-updater /etc/conflux","--property=ProtectSystem=strict","--property=ProtectHome=yes","--property=PrivateTmp=yes","--property=NoNewPrivileges=yes","--property=CapabilityBoundingSet=","--property=User=conflux-migrate","--property=Group=conflux-migrate","--property=ReadWritePaths=/opt/conflux/migration-work/stage-test","--property=WorkingDirectory=/opt/conflux/migration-work/stage-test"}{
   if !slices.Contains(args,required){t.Fatalf("%s missing %s",action,required)}
  }
  for _,arg:=range args{if strings.HasPrefix(arg,"--property=InaccessiblePaths=")&&strings.Contains(arg," /run"){t.Fatal("regressed to failing /run namespace mask")}}
  if slices.Contains(args,"-workspace")==(action=="capabilities"){t.Fatalf("wrong workspace argument for %s",action)}
  if slices.Contains(args,"-confirm-staged-copy")!=(action=="migrate"){t.Fatalf("wrong confirmation for %s",action)}
 }
}

func TestMigrationCapabilities(t *testing.T){
 m:=Manifest{Schema:26,MigrationProtocol:1,MinimumSourceSchema:3}
 good:=`{"migration_protocol":1,"target_schema":26,"minimum_source_schema":1,"actions":["plan","migrate","validate"]}`
 if e:=checkMigrationCapabilities([]byte(good),m);e!=nil{t.Fatal(e)}
 for _,bad:=range []string{strings.Replace(good,"\"target_schema\":26","\"target_schema\":27",1),strings.Replace(good,"\"migration_protocol\":1","\"migration_protocol\":2",1),strings.Replace(good,"\"minimum_source_schema\":1","\"minimum_source_schema\":4",1),strings.Replace(good,",\"validate\"","",1),good+"{}","{}"}{
  if e:=checkMigrationCapabilities([]byte(bad),m);e==nil{t.Fatalf("invalid capability accepted: %s",bad)}
 }
}
type preflightService struct{stops int}
func(s *preflightService)Stop(context.Context)error{s.stops++;return nil}
func(*preflightService)Start(context.Context)error{return nil}
func(*preflightService)Healthy(context.Context,string)error{return nil}

func TestMigrationPreflightFailureLeavesCoreRunning(t *testing.T){
 root,state:=t.TempDir(),t.TempDir()
 for _,d:=range []string{"backups","updates"}{if e:=os.Mkdir(filepath.Join(state,d),0700);e!=nil{t.Fatal(e)}}
 for _,v:=range []string{"v1.0.0","v1.1.0"}{d:=filepath.Join(root,"releases",v);if e:=os.MkdirAll(d,0755);e!=nil{t.Fatal(e)};if e:=os.WriteFile(filepath.Join(d,"conflux"),[]byte(v),0755);e!=nil{t.Fatal(e)}}
 if e:=switchRelease(root,"v1.0.0");e!=nil{t.Fatal(e)}
 db:=filepath.Join(state,"live.db");if e:=os.WriteFile(db,[]byte("sentinel"),0600);e!=nil{t.Fatal(e)}
 svc:=&preflightService{}
 denied:=errors.New("sandbox unavailable")
 e:=activateManifest(context.Background(),root,state,db,Manifest{Version:"v1.1.0",Schema:26,MinimumSourceSchema:3,UpdateProtocol:1,MigrationProtocol:1},svc,func(context.Context,string,string,Manifest)error{return denied},func(context.Context,string,string,string,Manifest,int)(string,func(),error){t.Fatal("migration invoked after failed preflight");return "",nil,nil},"")
 if !errors.Is(e,denied)||svc.stops!=0{t.Fatalf("preflight did not prevent stop: %v, %d",e,svc.stops)}
 if _,e=os.Stat(filepath.Join(state,"transaction.json"));!os.IsNotExist(e){t.Fatal("activation journal created before preflight",e)}
 if v,e:=currentVersion(root);e!=nil||v!="v1.0.0"{t.Fatal("active release changed",v,e)}
 if raw,e:=os.ReadFile(db);e!=nil||string(raw)!="sentinel"{t.Fatal("live database changed",e)}
}
