package updater

import (
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "syscall"
)

// A stopped service has no SQLite writers. Copy the database and its WAL into
// a root-owned private workspace before opening SQLite. This avoids creating
// root-owned WAL/SHM sidecars in the application's writable state directory.
// Never use this routine while any database writer is running.
func withStoppedCopy(source,workspace string,fn func(string)error)error{
 dir,err:=os.MkdirTemp(workspace,".sqlite-")
 if err!=nil{return err};defer os.RemoveAll(dir)
 target:=filepath.Join(dir,"conflux.db")
 for _,suffix:=range []string{"","-wal"}{
  fd,e:=syscall.Open(source+suffix,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
  if suffix!=""&&errors.Is(e,os.ErrNotExist){continue};if e!=nil{return e}
  in:=os.NewFile(uintptr(fd),source+suffix)
  info,e:=in.Stat();if e!=nil||!info.Mode().IsRegular(){in.Close();return errors.New("invalid SQLite source file")}
  out,e:=os.OpenFile(target+suffix,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
  if e!=nil{in.Close();return e}
  n,e:=io.CopyN(out,in,info.Size())
  in.Close()
  closeErr:=out.Close()
  if e!=nil{return e};if closeErr!=nil{return closeErr}
  if n!=info.Size(){return errors.New("incomplete SQLite copy")}
 }
 return fn(target)
}

func backupStopped(ctx context.Context,source,destination string)error{
 return withStoppedCopy(source,filepath.Dir(destination),func(copy string)error{return Backup(ctx,copy,destination)})
}

func inspectStopped(ctx context.Context,source,workspace string)(int,error){
 var schema int
 err:=withStoppedCopy(source,workspace,func(copy string)error{
  var e error;schema,e=inspect(ctx,copy);return e
 })
 return schema,err
}
