package updater
import("context";"encoding/json";"fmt";"os";"path/filepath";"syscall")
func Recover(ctx context.Context,root,state,database string,svc Service)error{
 lock,e:=os.OpenFile(filepath.Join(root,".update.lock"),os.O_CREATE|os.O_RDWR,0600);if e!=nil{return e};defer lock.Close()
 if e=syscall.Flock(int(lock.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);e!=nil{return e};defer syscall.Flock(int(lock.Fd()),syscall.LOCK_UN)
 if e=replacementPending(state);e!=nil{return e}
 p:=filepath.Join(state,"transaction.json");b,e:=os.ReadFile(p);if os.IsNotExist(e){return nil};if e!=nil{return e}
 var t Transaction;if e=json.Unmarshal(b,&t);e!=nil{return e}
 if t.Phase=="committed"||t.Phase=="rolled-back"{return archiveCompleted(state)}
 if t.Database!=""&&t.Database!=database{return fmt.Errorf("transaction database differs from configured database; manual recovery required")}
 if t.Database==""{if _,ok:=svc.(Systemd);ok&&database!="/var/lib/conflux/conflux.db"{return fmt.Errorf("legacy transaction requires default database; manual recovery required")}}
 if !versionPattern.MatchString(t.Previous)||!versionPattern.MatchString(t.Next){return fmt.Errorf("invalid journal")}
 switch t.Phase{case "stopping","backup","migrating","database-switching","database-promoted","switching","starting","rollback","rollback-database":default:return fmt.Errorf("unknown transaction phase")}
 if e=rollback(ctx,root,database,p,t,svc);e!=nil{return e}
 return archiveCompleted(state)
}

func rollback(ctx context.Context,root,database,p string,t Transaction,svc Service)error{
 current,e:=currentVersion(root);if e!=nil{return e}
 if current!=t.Previous&&current!=t.Next{return fmt.Errorf("unexpected active release; manual recovery required")}
 if t.Promotion {if e=blockActivation(filepath.Dir(p));e!=nil{return e}}
 if e=svc.Stop(ctx);e!=nil{return e}
 if t.Promotion {
  boot,e:=os.ReadFile("/proc/sys/kernel/random/boot_id");if e!=nil||string(boot)!=t.BootID||t.MayHaveWritten||current!=t.Previous{return fmt.Errorf("database promotion may have exposed writes; service stopped, preserve live state and backup for manual recovery")}
  if filepath.Dir(t.Backup)!=filepath.Join(filepath.Dir(p),"backups"){return fmt.Errorf("invalid recovery backup path")}
  if _,e=ownedFile(t.Backup);e!=nil{return e}
  actual,e:=inspect(ctx,t.Backup);if e!=nil||actual!=t.PreviousSchema{return fmt.Errorf("invalid pre-migration recovery backup")}
  t.Phase="rollback-database";if e=saveTransaction(p,t);e!=nil{return e}
  if e=replaceStoppedDatabase(database,t.Backup,t.DatabaseUID,t.DatabaseGID);e!=nil{return e}
  t.Promotion=false
  t.Phase="rollback";if e=saveTransaction(p,t);e!=nil{return e}
 }
 schema,e:=inspectStopped(ctx,database,filepath.Dir(p))
 if e!=nil||!validSchema(schema){return fmt.Errorf("database requires manual recovery")}
 expected:=t.PreviousSchema
 if expected==0 {
  if t.NextSchema==0 {expected=legacySchema} else if current==t.Previous&&(t.Phase=="stopping"||t.Phase=="backup"){expected=schema}
 }
 if schema!=expected{return fmt.Errorf("database schema changed from %d to %d; service stopped, preserve live database and backup for manual recovery",expected,schema)}
 t.Phase="rollback";if e=saveTransaction(p,t);e!=nil{return e}
 if e=unblockActivation(filepath.Dir(p));e!=nil{return e}
 if e=switchRelease(root,t.Previous);e!=nil{return e}
 if e=svc.Start(ctx);e!=nil{return e}
 if e=healthySchema(ctx,svc,t.Previous,expected);e!=nil{return e}
 if e=verifyServiceDatabase(ctx,svc,database);e!=nil{return e}
 t.Phase="rolled-back";return saveTransaction(p,t)
}
