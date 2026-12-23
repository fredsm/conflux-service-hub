package updater

import (
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "regexp"
 "strings"
 "syscall"
)

// LocalInstallPending fences native update mutations after an interrupted
// installer run, even after its process lock has been released. The broker
// may start for readiness and status, but cannot enqueue a new operation.
func LocalInstallPending(root string) bool {
 if root != "/opt/conflux" {return false}
 _, err := os.Lstat("/var/lib/conflux-install/pending")
 return !os.IsNotExist(err)
}

var localIDPattern=regexp.MustCompile(`^install-[A-Za-z0-9]{12}$`)
const localInstallState="/var/lib/conflux-install"

func privateLocalFile(path string)([]byte,error){
 i,e:=os.Lstat(path)
 if e!=nil{return nil,e}
 st,ok:=i.Sys().(*syscall.Stat_t)
 if !ok||st.Uid!=0||st.Nlink!=1||!i.Mode().IsRegular()||i.Mode().Perm()&0077!=0{return nil,errors.New("untrusted local installation record")}
 return readBounded(path,4096)
}

// AuthorizeLocalCore is intentionally root-only, scoped to the exact pending
// installer journal and its signed target. Normal broker/CLI mutation entry
// points are still fenced. The installer also holds its own lifecycle lock;
// StageVerified/ActivateManifest retain their original update locking.
func AuthorizeLocalCore(root,id string)(string,error){
 if root!="/opt/conflux"||os.Geteuid()!=0||!localIDPattern.MatchString(id){return "",errors.New("invalid local installer authorization")}
 for _,dir:=range []string{localInstallState,filepath.Join(localInstallState,id)}{
  if e:=rootDirectory(dir);e!=nil{return "",e}
  i,e:=os.Lstat(dir);if e!=nil||i.Mode().Perm()&0077!=0{return "",errors.New("untrusted local installation directory")}
 }
 // A stale pending record alone is insufficient: the native installer must
 // still own its lifecycle lock. This also requires explicit installer recovery.
 lockPath:=filepath.Join(localInstallState,"install.lock")
 if _,e:=privateLocalFile(lockPath);e!=nil{return "",e}
 lock,e:=os.OpenFile(lockPath,os.O_RDWR,0);if e!=nil{return "",e};defer lock.Close()
 if e=syscall.Flock(int(lock.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);e==nil{_ = syscall.Flock(int(lock.Fd()),syscall.LOCK_UN);return "",errors.New("local installer lock is not held")}
 if e!=syscall.EWOULDBLOCK&&e!=syscall.EAGAIN{return "",e}
 pending,e:=privateLocalFile(filepath.Join(localInstallState,"pending"));if e!=nil||strings.TrimSpace(string(pending))!=id{return "",errors.New("local installation ID is not pending")}
 dir:=filepath.Join(localInstallState,id)
 phase,e:=privateLocalFile(filepath.Join(dir,"phase"));if e!=nil||strings.TrimSpace(string(phase))!="upgrade-core"{return "",errors.New("local Core activation is not authorized in this phase")}
 selection,e:=privateLocalFile(filepath.Join(dir,"selection"));if e!=nil{return "",e}
 return localCoreSelection(string(selection))
}

func localCoreSelection(selection string)(string,error){
 fields:=strings.Fields(selection)
 if len(fields)!=3||fields[0]!="upgrade"||(fields[1]!="core"&&fields[1]!="all")||!stableVersion(fields[2]){return "",errors.New("local installation does not authorize a Core upgrade")}
 return fields[2],nil
}

// A local recovery must not accidentally recover an unrelated transaction.
func CheckLocalRecoveryTarget(state,release string)error{
 b,e:=readBounded(filepath.Join(state,"transaction.json"),65536);if e!=nil{return e}
 var t Transaction
 if e=json.Unmarshal(b,&t);e!=nil{return e}
 if t.Next!=release{return errors.New("Core recovery target is not the local installation release")}
 return nil
}
