package updater

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "syscall"
 "time"

 "github.com/fredsm/conflux-service-hub/internal/updatecontrol"
)

const updaterControlUnit="conflux-updater-control.service"
const updaterReplaceUnit="conflux-updater-replace.service"
const TrustedReleaseKey="/etc/conflux/release-public.pem"

type replacement struct{
 updatecontrol.UpdaterReplacement
 OldSHA string `json:"old_sha256,omitempty"`
 NewSHA string `json:"new_sha256"`
}
func replacementDir(state string)string{return filepath.Join(state,"updater-replacement")}
func updaterPath(root string)string{return filepath.Join(root,"updater","conflux-updater")}
func previousUpdater(root string)string{return filepath.Join(root,"updater","conflux-updater.previous")}
func terminalReplacement(phase string)bool{return phase=="committed"||phase=="rolled-back"||phase=="failed"}

func readReplacement(state string)(*replacement,error){
 raw,e:=readBounded(filepath.Join(replacementDir(state),"journal.json"),65536)
 if os.IsNotExist(e){if _,err:=os.Lstat(replacementDir(state));os.IsNotExist(err){return nil,nil};return nil,errors.New("incomplete updater replacement journal")}
 if e!=nil{return nil,e}
 var t replacement
 if e=json.Unmarshal(raw,&t);e!=nil{return nil,e}
 if !stableVersion(t.Previous)||!stableVersion(t.Next)||checkUpgrade(t.Previous,t.Next)!=nil||!validDigest(t.NewSHA){return nil,errors.New("invalid updater replacement journal")}
 switch t.Phase{case "queued","failed":case "prepared","switching","starting","rolling-back","committed","rolled-back","manual-recovery":if !validDigest(t.OldSHA){return nil,errors.New("invalid previous updater digest")};default:return nil,errors.New("unknown updater replacement phase")}
 return &t,nil
}
func validDigest(s string)bool{b,e:=hex.DecodeString(s);return e==nil&&len(b)==sha256.Size}
func replacementPending(state string)error{
 t,e:=readReplacement(state);if e!=nil{return e}
 if t!=nil&&!terminalReplacement(t.Phase){return errors.New("updater replacement pending; inspect replacement status")}
 return nil
}

func atomicWrite(path string,data []byte,mode os.FileMode)error{
 f,e:=os.CreateTemp(filepath.Dir(path),".replace-");if e!=nil{return e};defer os.Remove(f.Name())
 _,e=f.Write(data);if e==nil{e=f.Chmod(mode)};if e==nil{e=f.Sync()}
 ce:=f.Close();if e!=nil{return e};if ce!=nil{return ce}
 if e=os.Rename(f.Name(),path);e!=nil{return e}
 return syncDir(filepath.Dir(path))
}
func saveReplacement(dir string,t *replacement)error{
 raw,e:=json.Marshal(t);if e!=nil{return e};return atomicWrite(filepath.Join(dir,"journal.json"),raw,0600)
}
func hashBytes(data []byte)string{sum:=sha256.Sum256(data);return hex.EncodeToString(sum[:])}
func checkFileDigest(path,digest string)([]byte,error){
 raw,e:=readBounded(path,MaxPackage);if e!=nil{return nil,e}
 if hashBytes(raw)!=digest{return nil,errors.New("updater executable digest mismatch")}
 return raw,nil
}
func rootDirectory(path string)error{
 i,e:=os.Lstat(path);if e!=nil{return e}
 st,ok:=i.Sys().(*syscall.Stat_t);if !ok||st.Uid!=0||!i.IsDir()||i.Mode().Perm()&0022!=0{return errors.New("untrusted updater directory")}
 return nil
}
func lockUpdates(root string)(*os.File,error){
 f,e:=os.OpenFile(filepath.Join(root,".update.lock"),os.O_CREATE|os.O_RDWR,0600);if e!=nil{return nil,e}
 if e=syscall.Flock(int(f.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);e!=nil{f.Close();return nil,e};return f,nil
}
func unlockUpdates(f *os.File){_ = syscall.Flock(int(f.Fd()),syscall.LOCK_UN);_ = f.Close()}

func QueueUpdater(root,state string,raw,sig,key,binary []byte)error{
 if os.Geteuid()!=0{return errors.New("updater replacement requires root")}
 if e:=rootDirectory(state);e!=nil{return e};if e:=rootDirectory(filepath.Dir(updaterPath(root)));e!=nil{return e}
 lock,e:=lockUpdates(root);if e!=nil{return e};defer unlockUpdates(lock)
 if e=replacementPending(state);e!=nil{return e}
 if e=archiveCompleted(state);e!=nil{return e}
 if i,se:=os.Lstat(filepath.Join(root,"updater","conflux-updater-supervisor"));se!=nil||!i.Mode().IsRegular()||i.Mode().Perm()&0111==0{return errors.New("trusted updater supervisor is not installed")}
 m,a,e:=VerifyUpdater(raw,sig,key);if e!=nil{return e}
 if e=checkUpgrade(BuildVersion,m.Updater.Version);e!=nil{return e}
 if e=CheckPackage(a,binary);e!=nil{return e}
 stage,e:=os.MkdirTemp(state,".updater-request-");if e!=nil{return e};defer os.RemoveAll(stage)
 for name,data:=range map[string][]byte{"manifest.json":raw,"manifest.sig":sig,"candidate":binary}{
  mode:=os.FileMode(0600);if name=="candidate"{mode=0700}
  if e=atomicWrite(filepath.Join(stage,name),data,mode);e!=nil{return e}
 }
 t:=replacement{UpdaterReplacement:updatecontrol.UpdaterReplacement{Previous:BuildVersion,Next:m.Updater.Version,Phase:"queued",Started:time.Now().Unix()},NewSHA:a.SHA256}
 if e=saveReplacement(stage,&t);e!=nil{return e}
 target:=replacementDir(state)
 // Only terminal old requests can be removed. The active executable and
 // previous binary are never stored in the request directory.
 if e=os.RemoveAll(target);e!=nil{return e}
 if e=os.Rename(stage,target);e!=nil{return e}
 return syncDir(state)
}

func QueueOfflineUpdater(root,state,bundle,keyPath string)error{
 b:=controlBroker{key:keyPath};key,e:=b.publicKey();if e!=nil{return e}
 raw,e:=readBounded(filepath.Join(bundle,"manifest.json"),1<<20);if e!=nil{return e}
 sig,e:=readBounded(filepath.Join(bundle,"manifest.sig"),64);if e!=nil{return e}
 _,a,e:=VerifyUpdater(raw,sig,key);if e!=nil{return e}
 binary,e:=readBounded(filepath.Join(bundle,a.Name),a.Size);if e!=nil{return e}
 return QueueUpdater(root,state,raw,sig,key,binary)
}
func DispatchUpdater(ctx context.Context)error{_,e:=systemctl(ctx,"--no-block","start",updaterReplaceUnit);return e}

func updaterInfo(ctx context.Context,path string)(UpdaterBuildInfo,error){
 var result UpdaterBuildInfo
 c,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
 cmd:=exec.CommandContext(c,path,"-build-info")
 var out limitedOutput;cmd.Stdout=&out;cmd.Stderr=io.Discard
 if e:=cmd.Run();e!=nil{return result,e}
 if e:=json.Unmarshal(out.b.Bytes(),&result);e!=nil{return result,e}
 if !stableVersion(result.Version)||result.ReplacementProtocol!=ReplacementProtocol||result.UpdateProtocol<=0||result.MigrationProtocol<=0{return result,errors.New("invalid updater build information")}
 return result,nil
}

// InstalledUpdaterInfo queries the running broker without invoking its disk
// executable. This is used by independent local repair and downgrade checks.
func InstalledUpdaterInfo(ctx context.Context,root string)(UpdaterBuildInfo,error){
 var info UpdaterBuildInfo
 ctx,cancel:=context.WithTimeout(ctx,3*time.Second);defer cancel()
 pid,e:=systemctl(ctx,"show","--property=MainPID","--value",updaterControlUnit)
 if e!=nil{return info,e}
 n,e:=strconv.Atoi(pid);if e!=nil||n<=0{return info,errors.New("updater service is not running")}
 disk,de:=os.Stat(updaterPath(root));running,re:=os.Stat(filepath.Join("/proc",pid,"exe"))
 if de!=nil||re!=nil||!os.SameFile(disk,running){return info,errors.New("updater process identity mismatch")}
 status,e:=(updatecontrol.Client{}).Call(ctx,updatecontrol.Request{Action:"status"})
 if e!=nil||!status.KeyReady||!stableVersion(status.UpdaterVersion)||status.ReplacementProtocol!=ReplacementProtocol||status.UpdateProtocol!=UpdateProtocol||status.MigrationProtocol!=MigrationProtocol{return info,errors.New("incompatible or unavailable installed updater")}
 return UpdaterBuildInfo{Version:status.UpdaterVersion,ReplacementProtocol:status.ReplacementProtocol,UpdateProtocol:status.UpdateProtocol,MigrationProtocol:status.MigrationProtocol},nil
}

// Verify the running service executable identity as well as the authenticated
// root-peer control socket's reported build version. Core is never probed or stopped.
func ProbeUpdater(ctx context.Context,root,version string)error{
 ctx,cancel:=context.WithTimeout(ctx,30*time.Second);defer cancel()
 for{
  pid,e:=systemctl(ctx,"show","--property=MainPID","--value",updaterControlUnit)
  if e==nil {
   if n,pe:=strconv.Atoi(pid);pe==nil&&n>0{
    disk,de:=os.Stat(updaterPath(root));running,re:=os.Stat(filepath.Join("/proc",pid,"exe"))
    if de==nil&&re==nil&&os.SameFile(disk,running){
     s,se:=(updatecontrol.Client{}).Call(ctx,updatecontrol.Request{Action:"status"})
     if se==nil&&s.UpdaterVersion==version&&s.ReplacementProtocol==ReplacementProtocol&&s.KeyReady{return nil}
    }
   }
  }
  select{case <-ctx.Done():return errors.New("updater control readiness failed");case <-time.After(500*time.Millisecond):}
 }
}

func verifiedQueuedBinary(state,keyPath string,t *replacement)([]byte,error){
 dir:=replacementDir(state)
 b:=controlBroker{key:keyPath};key,e:=b.publicKey();if e!=nil{return nil,e}
 raw,e:=readBounded(filepath.Join(dir,"manifest.json"),1<<20);if e!=nil{return nil,e}
 sig,e:=readBounded(filepath.Join(dir,"manifest.sig"),64);if e!=nil{return nil,e}
 m,a,e:=VerifyUpdater(raw,sig,key);if e!=nil{return nil,e}
 if m.Updater.Version!=t.Next||a.SHA256!=t.NewSHA{return nil,errors.New("queued updater disagrees with signed release")}
 binary,e:=readBounded(filepath.Join(dir,"candidate"),a.Size);if e!=nil{return nil,e}
 if e=CheckPackage(a,binary);e!=nil{return nil,e};return binary,nil
}
func startUpdater(ctx context.Context)error{
 _,_=systemctl(ctx,"reset-failed",updaterControlUnit)
 _,e:=systemctl(ctx,"start",updaterControlUnit);return e
}
func finishReplacement(state string,t *replacement,phase,message string)error{
 t.Phase=phase;t.Error=message;t.Finished=time.Now().Unix()
 if e:=saveReplacement(replacementDir(state),t);e!=nil{return e}
 // A completed journal contains all necessary redacted history; remove the
 // staged binary to avoid retaining large stale release payloads.
 _=os.Remove(filepath.Join(replacementDir(state),"candidate"))
 return syncDir(replacementDir(state))
}
func restoreUpdater(root string,t *replacement)error{
 raw,e:=checkFileDigest(previousUpdater(root),t.OldSHA);if e!=nil{return e}
 return atomicWrite(updaterPath(root),raw,0755)
}

func rollbackUpdater(ctx context.Context,root,state string,t *replacement)error{
 _,e:=systemctl(ctx,"stop",updaterControlUnit);if e!=nil{return e}
 t.Phase="rolling-back";if e=saveReplacement(replacementDir(state),t);e!=nil{return e}
 if e=restoreUpdater(root,t);e!=nil{return e}
 if e=startUpdater(ctx);e!=nil{return e}
 if e=ProbeUpdater(ctx,root,t.Previous);e!=nil{return e}
 return finishReplacement(state,t,"rolled-back","Candidate failed readiness; previous updater restored.")
}

// SuperviseUpdater is called only by the separate root-owned one-shot unit.
// It never replaces its own executable and never touches Conflux Core or SQLite.
func SuperviseUpdater(ctx context.Context,root,state,keyPath string)(result error){
 if os.Geteuid()!=0{return errors.New("supervisor requires root")}
 if e:=rootDirectory(state);e!=nil{return e};if e:=rootDirectory(filepath.Dir(updaterPath(root)));e!=nil{return e}
 lock,e:=lockUpdates(root);if e!=nil{return e};defer unlockUpdates(lock)
 t,e:=readReplacement(state);if e!=nil{return e};if t==nil||terminalReplacement(t.Phase){return nil}
 if e=archiveCompleted(state);e!=nil{return e}
 if t.Phase!="queued"{return rollbackUpdater(ctx,root,state,t)}
 prepared:=false
 defer func(){
  if result==nil{return}
  if !prepared{result=errors.Join(result,finishReplacement(state,t,"failed","Updater candidate rejected before replacement."));return}
  recovery,cancel:=context.WithTimeout(context.Background(),150*time.Second);defer cancel()
  if re:=rollbackUpdater(recovery,root,state,t);re!=nil{
   t.Phase="manual-recovery";t.Error="Updater rollback could not be verified; local recovery required.";_ = saveReplacement(replacementDir(state),t)
   result=errors.Join(result,re)
  }
 }()
 binary,e:=verifiedQueuedBinary(state,keyPath,t);if e!=nil{return e}
 current,e:=updaterInfo(ctx,updaterPath(root));if e!=nil||current.Version!=t.Previous{return errors.New("installed updater version changed")}
 if e=ProbeUpdater(ctx,root,t.Previous);e!=nil{return e}
 // Execute only the signed, digest-verified candidate for its build identity.
 candidate,e:=updaterInfo(ctx,filepath.Join(replacementDir(state),"candidate"));if e!=nil||candidate.Version!=t.Next{return errors.New("candidate updater build identity mismatch")}
 old,e:=readBounded(updaterPath(root),MaxPackage);if e!=nil{return e}
 t.OldSHA=hashBytes(old)
 if e=atomicWrite(previousUpdater(root),old,0700);e!=nil{return e}
 t.Phase="prepared";if e=saveReplacement(replacementDir(state),t);e!=nil{return e};prepared=true
 if _,e=systemctl(ctx,"stop",updaterControlUnit);e!=nil{return e}
 t.Phase="switching";if e=saveReplacement(replacementDir(state),t);e!=nil{return e}
 if e=atomicWrite(updaterPath(root),binary,0755);e!=nil{return e}
 t.Phase="starting";if e=saveReplacement(replacementDir(state),t);e!=nil{return e}
 if e=startUpdater(ctx);e!=nil{return e}
 if e=ProbeUpdater(ctx,root,t.Next);e!=nil{return e}
 return finishReplacement(state,t,"committed","")
}

// GuardUpdaterStart runs before every control service start. If a supervisor
// died during a swap, restore the authenticated previous bytes before launch.
// While the supervisor holds the common lock, permit only the exact candidate
// or previous binary appropriate for its durable phase.
func GuardUpdaterStart(root,state string)error{
 t,e:=readReplacement(state);if e!=nil{return e}
 if t==nil||terminalReplacement(t.Phase)||t.Phase=="queued"{return nil}
 lock,e:=lockUpdates(root)
 if e!=nil{
  if !errors.Is(e,syscall.EWOULDBLOCK)&&!errors.Is(e,syscall.EAGAIN){return e}
  digest:="";switch t.Phase{case "starting":digest=t.NewSHA;case "rolling-back":digest=t.OldSHA}
  if digest==""{return errors.New("updater replacement is not ready to start")}
  _,e=checkFileDigest(updaterPath(root),digest);return e
 }
 defer unlockUpdates(lock)
 // Reread once locked, in case the supervisor completed between observations.
 t,e=readReplacement(state);if e!=nil{return e}
 if t==nil||terminalReplacement(t.Phase)||t.Phase=="queued"{return nil}
 if e=restoreUpdater(root,t);e!=nil{return fmt.Errorf("updater boot recovery: %w",e)}
 return finishReplacement(state,t,"rolled-back","Interrupted replacement: previous updater restored before start.")
}
