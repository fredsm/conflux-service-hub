package updater

import (
 "archive/tar"
 "bytes"
 "compress/gzip"
 "errors"
 "io"
 "os"
 "path/filepath"
 "syscall"
)

// Stage installs only the application executable. Deployment configuration and
// the independent updater are deliberately not overwritten by a staged release.
func Stage(root string,m Manifest,a Asset,data []byte) error {
 if !versionPattern.MatchString(m.Version) || len(m.Version)>80{return errors.New("invalid release version")}
 if err:=CheckPackage(a,data);err!=nil{return err}
 releases:=filepath.Join(root,"releases")
 lock,err:=os.OpenFile(filepath.Join(root,".update.lock"),os.O_CREATE|os.O_RDWR,0600)
 if err!=nil{return err};defer lock.Close()
 if err=syscall.Flock(int(lock.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);err!=nil{return err}
 defer syscall.Flock(int(lock.Fd()),syscall.LOCK_UN)
 target:=filepath.Join(releases,m.Version)
 if _,err=os.Lstat(target);!os.IsNotExist(err){return errors.New("release already exists or cannot be inspected")}
 dir,err:=os.MkdirTemp(releases,".stage-")
 if err!=nil{return err};defer os.RemoveAll(dir)
 gz,err:=gzip.NewReader(bytes.NewReader(data))
 if err!=nil{return err};defer gz.Close()
 tr:=tar.NewReader(io.LimitReader(gz,MaxPackage+1))
 found:=false
 for {
  h,err:=tr.Next()
  if err==io.EOF{break};if err!=nil{return err}
  if h.Name!="conflux"{continue}
  if found || h.Typeflag!=tar.TypeReg || h.Size<=0 || h.Size>MaxPackage{return errors.New("invalid executable entry")}
  f,err:=os.OpenFile(filepath.Join(dir,"conflux"),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0755)
  if err!=nil{return err}
  _,err=io.CopyN(f,tr,h.Size)
  if err==nil{err=f.Sync()}
  closeErr:=f.Close()
  if err!=nil{return err};if closeErr!=nil{return closeErr}
  found=true
 }
 if !found{return errors.New("missing executable")}
 if err=os.Chmod(dir,0755);err!=nil{return err}
 if err=os.Rename(dir,target);err!=nil{return err}
 return syncDir(releases)
}

func syncDir(path string)error{ f,err:=os.Open(path);if err!=nil{return err};defer f.Close();return f.Sync() }

// switchRelease is reserved for the future stopped-service transaction.
// It is intentionally not exposed by the updater CLI before backup and recovery.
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
