package updater

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "os/exec"
 "os/user"
 "path/filepath"
 "regexp"
 "strconv"
 "syscall"
 "time"
)

type migrationReport struct {
 Protocol int `json:"migration_protocol"`
 Action string `json:"action"`
 Source int `json:"source_schema"`
 Target int `json:"target_schema"`
 Steps []int `json:"steps"`
 Integrity bool `json:"integrity_ok"`
 Preservation bool `json:"preservation_checked"`
 Keys bool `json:"vault_keys_verified"`
}
type migrationPrepare func(context.Context,string,string,string,Manifest,int)(string,func(),error)

func ownedFile(path string)(*syscall.Stat_t,error){
 i,e:=os.Lstat(path);if e!=nil{return nil,e}
 st,ok:=i.Sys().(*syscall.Stat_t)
 if !ok||!i.Mode().IsRegular()||st.Nlink!=1{return nil,errors.New("expected standalone regular file")}
 return st,nil
}

func copyPrivate(source,destination string,uid,gid int)error{
 fd,e:=syscall.Open(source,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0);if e!=nil{return e}
 in:=os.NewFile(uintptr(fd),source);defer in.Close()
 i,e:=in.Stat();if e!=nil||!i.Mode().IsRegular(){return errors.New("invalid copy source")}
 out,e:=os.OpenFile(destination,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);if e!=nil{return e}
 _,e=io.CopyN(out,in,i.Size());if e==nil{e=out.Chown(uid,gid)};if e==nil{e=out.Sync()}
 ce:=out.Close();if e!=nil{return e};return ce
}

var keyMember=regexp.MustCompile(`^key-[0-9]{10}$`)
func copyMigrationKeys(database,workspace string,uid,gid int)error{
 source:=database+".vault-keys"
 if path:=os.Getenv("CONFLUX_VAULT_KEY_DIR");path!=""{source=path}
 i,e:=os.Lstat(source);if os.IsNotExist(e){return nil};if e!=nil{return e}
 resolved,e:=filepath.EvalSymlinks(source);if e!=nil||resolved!=source||!i.IsDir()||i.Mode().Perm()!=0700{return errors.New("invalid Vault key directory")}
 db,e:=ownedFile(database);if e!=nil{return e}
 st,ok:=i.Sys().(*syscall.Stat_t);if !ok||st.Uid!=db.Uid{return errors.New("invalid Vault key owner")}
 entries,e:=os.ReadDir(source);if e!=nil{return e};if len(entries)>2048{return errors.New("too many Vault key files")}
 dest:=filepath.Join(workspace,"conflux.db.vault-keys")
 if e=os.Mkdir(dest,0700);e!=nil{return e}
 for _,entry:=range entries{
  if !keyMember.MatchString(entry.Name()){continue}
  path:=filepath.Join(source,entry.Name());info,e:=os.Lstat(path);if e!=nil{return e}
  st,e:=ownedFile(path);if e!=nil||st.Uid!=db.Uid||info.Mode().Perm()!=0600||info.Size()!=32{return errors.New("invalid Vault key file")}
  if e=copyPrivate(path,filepath.Join(dest,entry.Name()),uid,gid);e!=nil{return e}
 }
 return os.Chown(dest,uid,gid)
}

type limitedOutput struct{ b bytes.Buffer }
func (l *limitedOutput)Write(p []byte)(int,error){
 if l.b.Len()+len(p)>65536{return 0,errors.New("migration report exceeds limit")}
 return l.b.Write(p)
}

// A distinct non-login UID cannot access live Core state or updater backups.
// The transient unit limits network families, writes, capabilities and runtime.
// A failure is never treated as permission to run without the sandbox.
func runMigration(ctx context.Context,binary,workspace,action string,source int)(migrationReport,error){
 var r migrationReport
 args:=[]string{"-action",action,"-workspace",workspace}
 if action=="migrate"{args=append(args,"-source-schema",strconv.Itoa(source),"-confirm-staged-copy")}
 unit:=fmt.Sprintf("conflux-migration-%d",time.Now().UnixNano())
 options:=[]string{"--unit="+unit,"--wait","--collect","--pipe","--quiet","--service-type=exec",
 "--property=User=conflux-migrate","--property=Group=conflux-migrate","--property=NoNewPrivileges=yes",
 "--property=ProtectSystem=strict","--property=ProtectHome=yes","--property=PrivateTmp=yes",
 "--property=RestrictAddressFamilies=AF_UNIX","--property=CapabilityBoundingSet=",
 "--property=UMask=0077","--property=RuntimeMaxSec=900","--property=TimeoutStopSec=5",
 "--property=ReadWritePaths="+workspace,"--property=WorkingDirectory="+workspace,
 "--property=InaccessiblePaths=/var/lib/conflux /var/lib/conflux-updater /etc/conflux /run",
 "--",binary}
 options=append(options,args...)
 call,cancel:=context.WithTimeout(ctx,15*time.Minute);defer cancel()
 cmd:=exec.CommandContext(call,"/usr/bin/systemd-run",options...)
 var output limitedOutput;cmd.Stdout=&output;cmd.Stderr=io.Discard
 if e:=cmd.Run();e!=nil{
  stop,done:=context.WithTimeout(context.Background(),15*time.Second);defer done()
  _,_=systemctl(stop,"stop",unit+".service")
  return r,fmt.Errorf("candidate migrator %s failed: %w",action,e)
 }
 d:=json.NewDecoder(bytes.NewReader(output.b.Bytes()))
 if d.Decode(&r)!=nil||d.Decode(new(any))!=io.EOF{return r,errors.New("invalid migration report")}
 return r,nil
}

func checkMigrationReport(r migrationReport,action string,source,target int)error{
 if r.Protocol!=MigrationProtocol||r.Action!=action||r.Source!=source||r.Target!=target||!r.Integrity{return errors.New("migration report does not match signed release")}
 if action=="migrate"&&(!r.Preservation||!r.Keys){return errors.New("migration preservation or Vault verification missing")}
 if action=="validate"&&!r.Keys{return errors.New("Vault verification missing")}
 if target-source!=len(r.Steps){return errors.New("migration step count mismatch")}
 for i,step:=range r.Steps{if step!=source+i+1{return errors.New("invalid migration step sequence")}}
 return nil
}

func prepareMigration(ctx context.Context,root,database,backup string,m Manifest,source int)(string,func(),error){
 noop:=func(){}
 account,e:=user.Lookup("conflux-migrate");if e!=nil{return "",noop,errors.New("dedicated migration account missing; complete native updater transition")}
 uid,e:=strconv.Atoi(account.Uid);if e!=nil||uid<=0{return "",noop,errors.New("invalid migration UID")}
 gid,e:=strconv.Atoi(account.Gid);if e!=nil||gid<=0{return "",noop,errors.New("invalid migration GID")}
 db,e:=ownedFile(database);if e!=nil{return "",noop,e};if uint32(uid)==db.Uid||uint32(gid)==db.Gid{return "",noop,errors.New("migration identity must be separate from Core")}
 groups,e:=account.GroupIds();if e!=nil||len(groups)!=1||groups[0]!=account.Gid{return "",noop,errors.New("migration account has unexpected group membership")}
 base:=filepath.Join(root,"migration-work")
 i,e:=os.Lstat(base);if e!=nil{return "",noop,e}
 st,ok:=i.Sys().(*syscall.Stat_t);if !ok||st.Uid!=0||!i.IsDir()||i.Mode().Perm()!=0711{return "",noop,errors.New("untrusted migration workspace parent")}
 if e=checkSpace(database,base);e!=nil{return "",noop,e}
 binary:=filepath.Join(root,"releases",m.Version,"conflux-migrator")
 bi,e:=os.Lstat(binary);if e!=nil{return "",noop,e};bst,e:=ownedFile(binary);if e!=nil||bst.Uid!=0||bi.Mode().Perm()!=0755{return "",noop,errors.New("untrusted migrator executable")}
 workspace,e:=os.MkdirTemp(base,"stage-");if e!=nil{return "",noop,e}
 cleanup:=func(){_ = os.RemoveAll(workspace)}
 fail:=func(e error)(string,func(),error){cleanup();return "",noop,e}
 path:=filepath.Join(workspace,"conflux.db")
 if e=copyPrivate(backup,path,uid,gid);e!=nil{return fail(e)}
 if e=copyMigrationKeys(database,workspace,uid,gid);e!=nil{return fail(e)}
 if e=os.Chown(workspace,uid,gid);e!=nil{return fail(e)}
 for _,action:=range []string{"plan","migrate","validate"}{
  expected:=source;if action=="validate"{expected=m.Schema}
  report,e:=runMigration(ctx,binary,workspace,action,source);if e!=nil{return fail(e)}
  if e=checkMigrationReport(report,action,expected,m.Schema);e!=nil{return fail(e)}
 }
 if _,e=ownedFile(path);e!=nil{return fail(e)}
 for _,suffix:=range []string{"-wal","-shm","-journal"}{if _,e=os.Lstat(path+suffix);!os.IsNotExist(e){return fail(errors.New("candidate database is not standalone"))}}
 actual,e:=inspect(ctx,path);if e!=nil||actual!=m.Schema{return fail(errors.New("candidate database schema or integrity mismatch"))}
 return path,cleanup,nil
}

// Replace a stopped database using a same-filesystem rename. Old database
// files, including sidecars, are retained in a separate private directory.
// The caller must persist promotion intent before entering this function.
func replaceStoppedDatabase(database,source string,uid,gid int)error{
 parent:=filepath.Dir(database)
 archive,e:=os.MkdirTemp(parent,".conflux-recovery-");if e!=nil{return e}
 temp:=filepath.Join(archive,"replacement")
 if e=copyPrivate(source,temp,uid,gid);e!=nil{return e}
 if e=syncDir(archive);e!=nil{return e}
 if e=syncDir(parent);e!=nil{return e}
 for _,suffix:=range []string{"","-wal","-shm","-journal"}{
  old:=database+suffix
  i,e:=os.Lstat(old);if os.IsNotExist(e){continue};if e!=nil{return e}
  if !i.Mode().IsRegular(){return errors.New("unexpected database file during promotion")}
  if e=os.Rename(old,filepath.Join(archive,"original"+suffix));e!=nil{return e}
  if e=syncDir(archive);e!=nil{return e};if e=syncDir(parent);e!=nil{return e}
 }
 if e=os.Rename(temp,database);e!=nil{return e}
 if e=syncDir(archive);e!=nil{return e};return syncDir(parent)
}

func blockActivation(state string)error{
 p:=filepath.Join(state,"activation-block")
 f,e:=os.OpenFile(p,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if os.IsExist(e){return syncDir(state)}
 if e!=nil{return e}
 e=f.Sync();ce:=f.Close();if e!=nil{return e};if ce!=nil{return ce};return syncDir(state)
}
func unblockActivation(state string)error{
 if e:=os.Remove(filepath.Join(state,"activation-block"));e!=nil&&!os.IsNotExist(e){return e}
 return syncDir(state)
}
