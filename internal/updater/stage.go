package updater

import (
 "bytes"
 "errors"
 "os"
 "path/filepath"
 "syscall"
)

// Stage installs only the application executable. Deployment configuration and
// the independent updater are deliberately not overwritten by a staged release.
func Stage(root string,m Manifest,a Asset,data []byte) error { return stage(root,m,a,data,false) }

// StageVerified permits reuse only when the staged executable exactly matches the newly verified package.
func StageVerified(root string,m Manifest,a Asset,data []byte) error { return stage(root,m,a,data,true) }

func stage(root string,m Manifest,a Asset,data []byte,reuse bool) error {
 if !versionPattern.MatchString(m.Version) || len(m.Version)>80{return errors.New("invalid release version")}
 if err:=CheckPackage(a,data);err!=nil{return err}
 releases:=filepath.Join(root,"releases")
 lock,err:=os.OpenFile(filepath.Join(root,".update.lock"),os.O_CREATE|os.O_RDWR,0600)
 if err!=nil{return err};defer lock.Close()
 if err=syscall.Flock(int(lock.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);err!=nil{return err}
 defer syscall.Flock(int(lock.Fd()),syscall.LOCK_UN)
 target:=filepath.Join(releases,m.Version)
 if !reuse {if _,err=os.Lstat(target);!os.IsNotExist(err){return errors.New("release already exists or cannot be inspected")}}
 dir,err:=os.MkdirTemp(releases,".stage-")
 if err!=nil{return err};defer os.RemoveAll(dir)
 if !validProtocols(m){return errors.New("unsupported update protocol")}
 if err=extractPackage(dir,data,false);err!=nil{return err}
 if m.MigrationProtocol==0 {if e:=os.Remove(filepath.Join(dir,"conflux-migrator"));e!=nil&&!os.IsNotExist(e){return e}}
 if m.MigrationProtocol!=0 {if info,e:=os.Lstat(filepath.Join(dir,"conflux-migrator"));e!=nil||!info.Mode().IsRegular(){return errors.New("signed release missing migrator")}}
 if info,e:=os.Lstat(target);e==nil{
  if !reuse||!info.IsDir(){return errors.New("invalid existing release")}
  names:=[]string{"conflux"};if m.MigrationProtocol!=0{names=append(names,"conflux-migrator")}
  for _,name:=range names{old,e:=readBounded(filepath.Join(target,name),MaxPackage);if e!=nil{return e};candidate,e:=readBounded(filepath.Join(dir,name),MaxPackage);if e!=nil{return e};if !bytes.Equal(old,candidate){return errors.New("staged release differs from verified package")}}
  return nil
 }else if !os.IsNotExist(e){return e}
 if err=syncDir(dir);err!=nil{return err}
 if err=os.Chmod(dir,0755);err!=nil{return err}
 if err=os.Rename(dir,target);err!=nil{return err}
 return syncDir(releases)
}

func syncDir(path string)error{ f,err:=os.Open(path);if err!=nil{return err};defer f.Close();return f.Sync() }

// switchRelease is used by the guarded stopped-service transaction.
func switchRelease(root,version string)error{
 if !versionPattern.MatchString(version)||len(version)>80{return errors.New("invalid release")}
 target:=filepath.Join("releases",version)
 info,err:=os.Lstat(filepath.Join(root,target,"conflux"))
 if err!=nil{return err};if !info.Mode().IsRegular(){return errors.New("invalid executable")}
 dir,err:=os.MkdirTemp(root,".switch-")
 if err!=nil{return err};defer os.RemoveAll(dir)
 link:=filepath.Join(dir,"current")
 if err=os.Symlink(target,link);err!=nil{return err}
 if err=os.Rename(link,filepath.Join(root,"current"));err!=nil{return err}
 return syncDir(root)
}
