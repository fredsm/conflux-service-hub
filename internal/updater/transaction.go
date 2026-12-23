package updater

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "syscall"
 "time"
)

// Service must stop all database writers and verify the expected release.
type Service interface {
 Stop(context.Context) error
 Start(context.Context) error
 Healthy(context.Context,string) error
}
type Transaction struct {
 PlanID string `json:"plan_id,omitempty"`
 Database string `json:"database,omitempty"`
 Previous string `json:"previous"`
 Next string `json:"next"`
 Backup string `json:"backup"`
 Phase string `json:"phase"`
 PreviousSchema int `json:"previous_schema,omitempty"`
 NextSchema int `json:"next_schema,omitempty"`
 Promotion bool `json:"database_promotion,omitempty"`
 MayHaveWritten bool `json:"candidate_may_have_written,omitempty"`
 DatabaseUID int `json:"database_uid,omitempty"`
 DatabaseGID int `json:"database_gid,omitempty"`
 BootID string `json:"boot_id,omitempty"`
}
func saveTransaction(path string,t Transaction)error{
 data,err:=json.Marshal(t);if err!=nil{return err}
 f,err:=os.CreateTemp(filepath.Dir(path),".transaction-");if err!=nil{return err}
 defer os.Remove(f.Name())
 _,err=f.Write(data);if err==nil{err=f.Sync()}
 closeErr:=f.Close();if err!=nil{return err};if closeErr!=nil{return closeErr}
 if err=os.Rename(f.Name(),path);err!=nil{return err}
 return syncDir(filepath.Dir(path))
}
func currentVersion(root string)(string,error){
 link,err:=os.Readlink(filepath.Join(root,"current"));if err!=nil{return "",err}
 v:=filepath.Base(link)
 if link!=filepath.Join("releases",v)||!versionPattern.MatchString(v){return "",errors.New("current release must be a versioned release")}
 return v,nil
}

func healthySchema(ctx context.Context,svc Service,version string,expected int) error {
 if v,ok:=svc.(interface{HealthySchema(context.Context,string,int)error});ok{return v.HealthySchema(ctx,version,expected)}
 return svc.Healthy(ctx,version)
}

// ActivateSchema preserves the pre-migration backup and refuses automatic
// reverse migrations once the live schema changes.
func ActivateSchema(ctx context.Context,root,state,database,next string,targetSchema int,svc Service)error{
 return ActivateManifest(ctx,root,state,database,Manifest{Version:next,Schema:targetSchema},svc)
}

func ActivateManifest(ctx context.Context,root,state,database string,m Manifest,svc Service)error{
 return activateManifestWithPlan(ctx,root,state,database,m,svc,prepareMigration,"")
}

type migrationPreflight func(context.Context,string,string,Manifest)error
func activateManifestWithPlan(ctx context.Context,root,state,database string,m Manifest,svc Service,prepare migrationPrepare,planID string)error{
 return activateManifest(ctx,root,state,database,m,svc,preflightMigration,prepare,planID)
}
func activateManifest(ctx context.Context,root,state,database string,m Manifest,svc Service,preflight migrationPreflight,prepare migrationPrepare,planID string)(result error){
 if planID!=""&&!validDigest(planID){return errors.New("invalid approved plan identity")}
 next,targetSchema:=m.Version,m.Schema
 if !validSchema(targetSchema)||!validProtocols(m){return errors.New("unsupported target schema or protocol")}
 if !versionPattern.MatchString(next){return errors.New("invalid candidate version")}
 lock,err:=os.OpenFile(filepath.Join(root,".update.lock"),os.O_CREATE|os.O_RDWR,0600);if err!=nil{return err};defer lock.Close()
 if err=syscall.Flock(int(lock.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);err!=nil{return err};defer syscall.Flock(int(lock.Fd()),syscall.LOCK_UN)
 if err=replacementPending(state);err!=nil{return err}
 journal:=filepath.Join(state,"transaction.json")
 if err=archiveCompleted(state);err!=nil{return err}
 previous,err:=currentVersion(root);if err!=nil{return err}
 if err=checkUpgrade(previous,next);err!=nil{return err}
 if err=checkSpace(database,filepath.Join(state,"backups"));err!=nil{return err}
 for _,v:=range []string{previous,next}{
  info,e:=os.Lstat(filepath.Join(root,"releases",v,"conflux"));if e!=nil{return e}
  if !info.Mode().IsRegular()||info.Mode().Perm()&0111==0{return errors.New("invalid release executable")}
 }
 if err=svc.Healthy(ctx,previous);err!=nil{return fmt.Errorf("current service is not healthy: %w",err)}
 if err=verifyServiceDatabase(ctx,svc,database);err!=nil{return err}
 st,err:=ownedFile(database);if err!=nil{return err}
 if m.MigrationProtocol!=0{
  if err=preflight(ctx,root,database,m);err!=nil{return fmt.Errorf("migration sandbox preflight failed before Core stop: %w",err)}
 }
 boot,err:=os.ReadFile("/proc/sys/kernel/random/boot_id");if err!=nil{return err}
 t:=Transaction{PlanID:planID,DatabaseUID:int(st.Uid),DatabaseGID:int(st.Gid),BootID:string(boot),Database:database,Previous:previous,Next:next,Backup:filepath.Join(state,"backups",fmt.Sprintf("%d.db",time.Now().UnixNano())),Phase:"stopping",NextSchema:targetSchema}
 if err=saveTransaction(journal,t);err!=nil{return err}
 // Any failure after recording intent attempts recovery, including backup,
 // journal writes and switching. A durable journal remains if recovery fails.
 defer func(){
  if result==nil{return}
  recovery,cancel:=context.WithTimeout(context.Background(),150*time.Second);defer cancel()
  result=errors.Join(result,rollback(recovery,root,database,journal,t,svc))
 }()
 if err=svc.Stop(ctx);err!=nil{return err}
 t.Phase="backup"
 if err=saveTransaction(journal,t);err!=nil{return err}
 if err=backupStopped(ctx,database,t.Backup);err!=nil{return err}
 t.PreviousSchema,err=inspect(ctx,t.Backup);if err!=nil{return err}
 if err=saveTransaction(journal,t);err!=nil{return err}
 if err=compatible(m,t.PreviousSchema);err!=nil{return err}
 if m.MigrationProtocol!=0{
  t.Phase="migrating";if err=saveTransaction(journal,t);err!=nil{return err}
  candidate,cleanup,e:=prepare(ctx,root,database,t.Backup,m,t.PreviousSchema);if e!=nil{return e};defer cleanup()
  if targetSchema>t.PreviousSchema{
   t.Phase="database-switching";t.Promotion=true
   if err=saveTransaction(journal,t);err!=nil{return err}
   if err=blockActivation(state);err!=nil{return err}
   if err=replaceStoppedDatabase(database,candidate,t.DatabaseUID,t.DatabaseGID);err!=nil{return err}
   t.Phase="database-promoted";if err=saveTransaction(journal,t);err!=nil{return err}
  }
 }
 t.Phase="switching"
 // Persist the write fence before exposing the new executable. Even an
 // interrupted start or an externally restarted service may write new data.
 if t.Promotion{t.MayHaveWritten=true}
 if err=saveTransaction(journal,t);err!=nil{return err}
 if err=switchRelease(root,next);err!=nil{return err}
 t.Phase="starting"
 if err=saveTransaction(journal,t);err!=nil{return err}
 if t.Promotion {if err=unblockActivation(state);err!=nil{return err}}
 if err=svc.Start(ctx);err!=nil{return err}
 if err=healthySchema(ctx,svc,next,targetSchema);err!=nil{return err}
 if err=verifyServiceDatabase(ctx,svc,database);err!=nil{return err}
 t.Phase="committed"
 return saveTransaction(journal,t)
}
