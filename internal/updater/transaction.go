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
 Previous string `json:"previous"`
 Next string `json:"next"`
 Backup string `json:"backup"`
 Phase string `json:"phase"`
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

// Activate is restricted to same-schema releases. It never restores a database
// automatically: a candidate may have accepted writes before a health failure.
func Activate(ctx context.Context,root,state,database,next string,svc Service)(result error){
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
 t:=Transaction{Previous:previous,Next:next,Backup:filepath.Join(state,"backups",fmt.Sprintf("%d.db",time.Now().UnixNano())),Phase:"stopping"}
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
 t.Phase="switching"
 if err=saveTransaction(journal,t);err!=nil{return err}
 if err=switchRelease(root,next);err!=nil{return err}
 t.Phase="starting"
 if err=saveTransaction(journal,t);err!=nil{return err}
 if err=svc.Start(ctx);err!=nil{return err}
 if err=svc.Healthy(ctx,next);err!=nil{return err}
 t.Phase="committed"
 return saveTransaction(journal,t)
}
