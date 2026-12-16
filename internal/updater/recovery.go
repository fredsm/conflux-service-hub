package updater
import("context";"encoding/json";"fmt";"os";"path/filepath";"syscall")
func Recover(ctx context.Context,root,state,database string,svc Service)error{
 lock,e:=os.OpenFile(filepath.Join(root,".update.lock"),os.O_CREATE|os.O_RDWR,0600);if e!=nil{return e};defer lock.Close()
 if e=syscall.Flock(int(lock.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);e!=nil{return e};defer syscall.Flock(int(lock.Fd()),syscall.LOCK_UN)
 p:=filepath.Join(state,"transaction.json");b,e:=os.ReadFile(p);if os.IsNotExist(e){return nil};if e!=nil{return e}
 var t Transaction;if e=json.Unmarshal(b,&t);e!=nil{return e}
 if t.Phase=="committed"||t.Phase=="rolled-back"{return archiveCompleted(state)}
 if !versionPattern.MatchString(t.Previous)||!versionPattern.MatchString(t.Next){return fmt.Errorf("invalid journal")}
 switch t.Phase{case "stopping","backup","switching","starting","rollback":default:return fmt.Errorf("unknown transaction phase")}
 if e=rollback(ctx,root,database,p,t,svc);e!=nil{return e}
 return archiveCompleted(state)
}

func rollback(ctx context.Context,root,database,p string,t Transaction,svc Service)error{
 current,e:=currentVersion(root);if e!=nil{return e}
 if current!=t.Previous&&current!=t.Next{return fmt.Errorf("unexpected active release; manual recovery required")}
 if e=svc.Stop(ctx);e!=nil{return e}
 schema,e:=inspectStopped(ctx,database,filepath.Dir(p));if e!=nil||schema!=3{return fmt.Errorf("database requires manual recovery")}
 t.Phase="rollback";if e=saveTransaction(p,t);e!=nil{return e}
 if e=switchRelease(root,t.Previous);e!=nil{return e}
 if e=svc.Start(ctx);e!=nil{return e}
 if e=svc.Healthy(ctx,t.Previous);e!=nil{return e}
 t.Phase="rolled-back";return saveTransaction(p,t)
}
