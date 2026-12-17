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
 "github.com/fredsm/conflux-service-hub/internal/schema"
 "github.com/fredsm/conflux-service-hub/internal/store"
)

// Service must stop all database writers and verify the expected release.
type Service interface {
 Stop(context.Context) error
 Start(context.Context) error
 Healthy(context.Context,string) error
}
type Transaction struct {
 Database string `json:"database,omitempty"`
 Previous string `json:"previous"`
 Next string `json:"next"`
 Backup string `json:"backup"`
 Phase string `json:"phase"`
 PreviousSchema int `json:"previous_schema,omitempty"`
 NextSchema int `json:"next_schema,omitempty"`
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

// Activate uses the current schema for internal callers. Signed update commands
// pass the exact target schema from the verified manifest to ActivateSchema.
func Activate(ctx context.Context,root,state,database,next string,svc Service) error {
 return ActivateSchema(ctx,root,state,database,next,schema.Current,svc)
}

func healthySchema(ctx context.Context,svc Service,version string,expected int) error {
 if v,ok:=svc.(interface{HealthySchema(context.Context,string,int)error});ok{return v.HealthySchema(ctx,version,expected)}
 return svc.Healthy(ctx,version)
}

// ActivateSchema preserves the pre-migration backup and refuses automatic
// reverse migrations once the live schema changes.
func ActivateSchema(ctx context.Context,root,state,database,next string,targetSchema int,svc Service)(result error){
 if !schema.Supported(targetSchema){return errors.New("unsupported target schema")}
 if !versionPattern.MatchString(next){return errors.New("invalid candidate version")}
 lock,err:=os.OpenFile(filepath.Join(root,".update.lock"),os.O_CREATE|os.O_RDWR,0600);if err!=nil{return err};defer lock.Close()
 if err=syscall.Flock(int(lock.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);err!=nil{return err};defer syscall.Flock(int(lock.Fd()),syscall.LOCK_UN)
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
 t:=Transaction{Database:database,Previous:previous,Next:next,Backup:filepath.Join(state,"backups",fmt.Sprintf("%d.db",time.Now().UnixNano())),Phase:"stopping",NextSchema:targetSchema}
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
 if targetSchema<t.PreviousSchema{return errors.New("database schema downgrade forbidden")}
 if targetSchema>t.PreviousSchema {
  // Exercise the same migration on a disposable copy, never on the backup.
  if err=withStoppedCopy(t.Backup,filepath.Dir(t.Backup),func(path string)error{
   db,e:=store.Open(ctx,path);if e!=nil{return e};defer db.Close()
   if e=db.Health(ctx);e!=nil{return e}
   actual,e:=inspect(ctx,path);if e!=nil{return e}
   if actual!=targetSchema{return errors.New("migration preview schema mismatch")}
   return nil
  });err!=nil{return fmt.Errorf("migration preview failed: %w",err)}
 }
 t.Phase="switching"
 if err=saveTransaction(journal,t);err!=nil{return err}
 if err=switchRelease(root,next);err!=nil{return err}
 t.Phase="starting"
 if err=saveTransaction(journal,t);err!=nil{return err}
 if err=svc.Start(ctx);err!=nil{return err}
 if err=healthySchema(ctx,svc,next,targetSchema);err!=nil{return err}
 if err=verifyServiceDatabase(ctx,svc,database);err!=nil{return err}
 t.Phase="committed"
 return saveTransaction(journal,t)
}
