//go:build linux

package transfer

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/fredsm/conflux-service-hub/internal/storage"
	"golang.org/x/sys/unix"
)

type diskSpool struct{ fd int }

func openSpool(root string)(spool,error){
	abs,e:=filepath.Abs(root);if e!=nil{return nil,storage.ErrDenied}
	parent,e:=unix.Openat2(unix.AT_FDCWD,filepath.Dir(abs),&unix.OpenHow{Flags:unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC,Resolve:unix.RESOLVE_NO_SYMLINKS|unix.RESOLVE_NO_MAGICLINKS})
	if e!=nil{return nil,storage.ErrDenied};defer unix.Close(parent)
	name:=filepath.Base(abs)
	e=unix.Mkdirat(parent,name,0700);if e!=nil&&!errors.Is(e,unix.EEXIST){return nil,storage.ErrUnavailable}
	fd,e:=unix.Openat2(parent,name,&unix.OpenHow{Flags:unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC,Resolve:unix.RESOLVE_BENEATH|unix.RESOLVE_NO_SYMLINKS|unix.RESOLVE_NO_MAGICLINKS|unix.RESOLVE_NO_XDEV})
	if e!=nil{return nil,storage.ErrDenied}
	var st unix.Stat_t
	if unix.Fstat(fd,&st)!=nil||st.Uid!=uint32(os.Geteuid())||st.Mode&0777!=0700{unix.Close(fd);return nil,storage.ErrDenied}
	if unix.Flock(fd,unix.LOCK_EX|unix.LOCK_NB)!=nil{unix.Close(fd);return nil,storage.ErrBusy}
	if unix.Fsync(parent)!=nil{unix.Close(fd);return nil,storage.ErrUnavailable}
	return &diskSpool{fd:fd},nil
}

func(s *diskSpool) file(id string,create bool)(*os.File,error){
	if !validID(id){return nil,storage.ErrDenied}
	flags:=unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK
	if create{flags|=unix.O_CREAT|unix.O_EXCL}
	fd,e:=unix.Openat(s.fd,id,flags,0600)
	if e!=nil{
		if errors.Is(e,unix.ENOENT){return nil,storage.ErrNotFound}
		if errors.Is(e,unix.EEXIST){return nil,storage.ErrConflict}
		return nil,storage.ErrUnavailable
	}
	var st unix.Stat_t
	if unix.Fstat(fd,&st)!=nil||st.Mode&unix.S_IFMT!=unix.S_IFREG||st.Mode&0777!=0600||st.Nlink!=1||st.Uid!=uint32(os.Geteuid()){
		unix.Close(fd);return nil,storage.ErrDenied
	}
	if create&&unix.Fsync(s.fd)!=nil{unix.Close(fd);return nil,storage.ErrUnavailable}
	return os.NewFile(uintptr(fd),"transfer-spool"),nil
}
func(s *diskSpool) create(id string)(*os.File,error){return s.file(id,true)}
func(s *diskSpool) open(id string)(*os.File,error){return s.file(id,false)}
func(s *diskSpool) remove(id string)error{
	f,e:=s.open(id);if errors.Is(e,storage.ErrNotFound){return nil};if e!=nil{return e};f.Close()
	if e=unix.Unlinkat(s.fd,id,0);e!=nil&&!errors.Is(e,unix.ENOENT){return storage.ErrUnavailable}
	if unix.Fsync(s.fd)!=nil{return storage.ErrUnavailable};return nil
}
func(s *diskSpool) names()([]string,error){
	fd,e:=unix.Openat(s.fd,".",unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC,0);if e!=nil{return nil,storage.ErrUnavailable}
	f:=os.NewFile(uintptr(fd),"transfer-spool-directory");defer f.Close()
	names,e:=f.Readdirnames(4097)
	if e!=nil&&!errors.Is(e,io.EOF){return nil,storage.ErrUnavailable}
	if len(names)>4096{return nil,storage.ErrLimit};return names,nil
}
func(s *diskSpool) available()(int64,error){
	var st unix.Statfs_t
	if unix.Fstatfs(s.fd,&st)!=nil||st.Bsize<=0||st.Blocks>uint64(1<<63-1)/uint64(st.Bsize)||st.Bavail>st.Blocks{return 0,storage.ErrUnavailable}
	return safeAvailable(int64(st.Bavail)*int64(st.Bsize),int64(st.Blocks)*int64(st.Bsize)),nil
}
func(s *diskSpool) close()error{return unix.Close(s.fd)}
