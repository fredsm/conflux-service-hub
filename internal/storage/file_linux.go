//go:build linux

package storage

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"golang.org/x/sys/unix"
)

func preparedFileScope(s *fileScope) (FileScope, error) { return s, nil }

func secureAt(root int, name string, flags uint64) (int, error) {
	fd, err := unix.Openat2(root, name, &unix.OpenHow{
		Flags: flags | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil { return -1, objectError(err) }
	return fd, nil
}

// Check each resolved directory entry's exact on-disk spelling. On a
// case-folding or normalization-insensitive filesystem a pathname may
// otherwise refer to a different grant. Work is bounded; very large
// directories may require a narrower share or a later indexed backend.
func exactChild(root int,name string,flags uint64,budget *int) (int,error) {
	fd,err := secureAt(root,name,flags)
	if err != nil { return -1,err }
	scan,err := secureAt(root,".",unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil { unix.Close(fd); return -1,err }
	dir := os.NewFile(uintptr(scan),"storage-name-check")
	defer dir.Close()
	for *budget > 0 {
		n := min(128,*budget)
		names,e := dir.Readdirnames(n)
		*budget -= len(names)
		for _,candidate := range names {
			if candidate == name {
				again,e := secureAt(root,name,unix.O_PATH)
				if e != nil { unix.Close(fd); return -1,e }
				same := sameFD(fd,again)
				unix.Close(again)
				if !same { unix.Close(fd); return -1,ErrConflict }
				return fd,nil
			}
		}
		if errors.Is(e,io.EOF) || len(names) == 0 {
			unix.Close(fd); return -1,ErrDenied
		}
		if e != nil { unix.Close(fd); return -1,ErrUnavailable }
	}
	unix.Close(fd)
	return -1,ErrLimit
}

func exactAt(root int,name string,flags uint64) (int,error) {
	if name == "" || name == "." { return secureAt(root,".",flags) }
	parts := strings.Split(name,"/")
	if len(parts) > 64 { return -1,ErrLimit }
	// Resolve the entire admitted path in one kernel operation, just like
	// the CDN reader. The component walk is a spelling check, not the
	// authority for which inode may be accessed.
	full,err := secureAt(root,name,flags)
	if err != nil { return -1,err }
	budget := MaxDirectoryEntries*4
	cur,err := secureAt(root,".",unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil { unix.Close(full); return -1,err }
	for i,part := range parts {
		f := uint64(unix.O_RDONLY|unix.O_DIRECTORY)
		if i == len(parts)-1 { f = flags }
		next,e := exactChild(cur,part,f,&budget)
		unix.Close(cur)
		if e != nil { unix.Close(full); return -1,e }
		cur = next
	}
	same := sameFD(cur,full)
	unix.Close(cur)
	if !same { unix.Close(full); return -1,ErrConflict }
	return full,nil
}

func dirAt(root int, name string) (int, error) {
	return exactAt(root,name,unix.O_RDONLY|unix.O_DIRECTORY)
}

func (s *fileScope) openShare() (int, error) {
	root, err := checkedRoot(s.resource.Definition)
	if err != nil { return -1, err }
	defer unix.Close(root)
	fd,err:=dirAt(root,s.prefix)
	if err!=nil{return -1,err}
	if s.expectedIdentity!=""{
		id,e:=identity(fd)
		if e!=nil||id.String()!=s.expectedIdentity {unix.Close(fd);return -1,ErrConflict}
	}
	return fd,nil
}

type fileIdentity struct { dev, ino, mount uint64 }
func (id fileIdentity) String()string{return fmt.Sprintf("%d:%d:%d",id.dev,id.ino,id.mount)}

func identity(fd int) (fileIdentity, error) {
	var st unix.Stat_t
	var sx unix.Statx_t
	if unix.Fstat(fd,&st) != nil ||
		unix.Statx(fd,"",unix.AT_EMPTY_PATH,unix.STATX_MNT_ID,&sx) != nil || sx.Mask&unix.STATX_MNT_ID == 0 {
		return fileIdentity{}, ErrUnavailable
	}
	return fileIdentity{uint64(st.Dev),uint64(st.Ino),sx.Mnt_id},nil
}

func sameFD(a,b int) bool {
	x,e := identity(a)
	y,f := identity(b)
	return e == nil && f == nil && x == y
}

func (s *fileScope) recheckShare(root int) error {
	current,err := s.openShare()
	if err != nil { return err }
	defer unix.Close(current)
	if !sameFD(root,current) { return ErrConflict }
	return nil
}

func entryAt(root int, name string) (DirectoryEntry,error) {
	fd,err := exactAt(root,name,unix.O_PATH)
	if err != nil { return DirectoryEntry{},err }
	defer unix.Close(fd)
	return entryFD(fd,name)
}
func entryFD(fd int,name string) (DirectoryEntry,error) {
	var st unix.Stat_t
	if unix.Fstat(fd,&st) != nil { return DirectoryEntry{},ErrUnavailable }
	directory := st.Mode&unix.S_IFMT == unix.S_IFDIR
	if !directory && (st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size < 0) {
		return DirectoryEntry{},ErrDenied
	}
	return DirectoryEntry{Name:name,Directory:directory,Metadata:metadataForStat(st)},nil
}

func (s *fileScope) Open(ctx context.Context,name string) (Object,error) {
	op := FileOperation{Operation:connectivity.FileRead,Name:name}
	if err := s.check(ctx,op); err != nil { return nil,err }
	if !s.service.acquire(s.resource.ID) { return nil,ErrBusy }
	root,err := s.openShare()
	if err != nil { s.service.release(s.resource.ID); return nil,err }
	defer unix.Close(root)
	// Match the exact entry before the shared secure opener is used.
	entry,err := entryAt(root,name)
	if err != nil || entry.Directory {
		s.service.release(s.resource.ID)
		if err == nil { err = ErrDenied }
		return nil,err
	}
	obj,err := openObjectAt(root,name)
	if err == nil && obj.Metadata() != entry.Metadata {
		obj.Close()
		err = ErrConflict
	}
	if err == nil {
		err = s.check(ctx,op)
		if err != nil { obj.Close() }
	}
	if err != nil { s.service.release(s.resource.ID); return nil,err }
	return &scopedObject{Object:obj,release:func(){ s.service.release(s.resource.ID) }},nil
}

func (s *fileScope) StatEntry(ctx context.Context,name string) (DirectoryEntry,error) {
	op := FileOperation{Operation:connectivity.FileStat,Name:name}
	if err := s.check(ctx,op); err != nil { return DirectoryEntry{},err }
	if !s.service.acquireFile(s.resource.ID,false) { return DirectoryEntry{},ErrBusy }
	defer s.service.releaseFile(s.resource.ID,false)
	root,err := s.openShare()
	if err != nil { return DirectoryEntry{},err }
	defer unix.Close(root)
	entry,err := entryAt(root,name)
	if err != nil { return DirectoryEntry{},err }
	if err = s.check(ctx,op); err != nil { return DirectoryEntry{},err }
	return entry,nil
}

func dirVersion(fd int) (string,error) {
	var st unix.Stat_t
	if unix.Fstat(fd,&st) != nil { return "",ErrUnavailable }
	return metadataForStat(st).Version,nil
}

// Cursor content is encrypted/authenticated, not just signed, so the offset
// does not disclose the count of entries hidden by per-entry authorization.
func (s *fileScope) cursorAAD(name,version string) []byte {
	return []byte(name+"\x00"+version)
}
func (s *fileScope) encodeCursor(name,version string,index int) (string,error) {
	nonce := make([]byte,s.cursor.NonceSize())
	if _,err := rand.Read(nonce); err != nil { return "",ErrUnavailable }
	var b [4]byte
	binary.BigEndian.PutUint32(b[:],uint32(index))
	out := s.cursor.Seal(nonce,nonce,b[:],s.cursorAAD(name,version))
	return base64.RawURLEncoding.EncodeToString(out),nil
}
func (s *fileScope) decodeCursor(name,version,token string) (int,error) {
	if token == "" { return 0,nil }
	if len(token) > 128 { return 0,ErrInvalidPath }
	b,err := base64.RawURLEncoding.DecodeString(token)
	n := s.cursor.NonceSize()
	if err != nil || len(b) != n+4+s.cursor.Overhead() { return 0,ErrInvalidPath }
	data,err := s.cursor.Open(nil,b[:n],b[n:],s.cursorAAD(name,version))
	if err != nil || len(data) != 4 { return 0,ErrConflict }
	i := int(binary.BigEndian.Uint32(data))
	if i < 1 || i > MaxDirectoryEntries { return 0,ErrInvalidPath }
	return i,nil
}

func (s *fileScope) List(ctx context.Context,name,cursor string,limit int) (DirectoryPage,error) {
	op := FileOperation{Operation:connectivity.FileList,Name:name}
	if err := s.check(ctx,op); err != nil { return DirectoryPage{},err }
	if limit < 1 || limit > MaxDirectoryPage { return DirectoryPage{},ErrLimit }
	if !s.service.acquireFile(s.resource.ID,false) { return DirectoryPage{},ErrBusy }
	defer s.service.releaseFile(s.resource.ID,false)
	root,err := s.openShare()
	if err != nil { return DirectoryPage{},err }
	defer unix.Close(root)
	fd,err := dirAt(root,name)
	if err != nil { return DirectoryPage{},err }
	dir := os.NewFile(uintptr(fd),"storage-directory")
	defer dir.Close()
	ver,err := dirVersion(fd)
	if err != nil { return DirectoryPage{},err }
	index,err := s.decodeCursor(name,ver,cursor)
	if err != nil { return DirectoryPage{},err }
	names,err := dir.Readdirnames(MaxDirectoryEntries+1)
	if err != nil && !errors.Is(err,io.EOF) { return DirectoryPage{},ErrUnavailable }
	if len(names) > MaxDirectoryEntries { return DirectoryPage{},ErrLimit }
	sort.Strings(names)
	if index > len(names) { return DirectoryPage{},ErrConflict }
	page := DirectoryPage{Entries:make([]DirectoryEntry,0,limit)}
	for index < len(names) && len(page.Entries) < limit {
		if err = ctx.Err(); err != nil { return DirectoryPage{},err }
		child := names[index]
		index++
		full := child
		if name != "" { full = name+"/"+child }
		if child == "" || !connectivity.ValidFileRelativePath(full) { continue }
		// Permission is checked before a child inode is inspected. Disallowed
		// children, symlinks and unsupported types are not disclosed.
		if err = s.check(ctx,FileOperation{Operation:connectivity.FileStat,Name:full}); err != nil {
			if errors.Is(err,ErrDenied) { continue }
			return DirectoryPage{},err
		}
		childFD,e := secureAt(fd,child,unix.O_PATH)
		if errors.Is(e,ErrDenied) || errors.Is(e,ErrNotFound) { continue }
		if e != nil { return DirectoryPage{},e }
		entry,e := entryFD(childFD,child)
		unix.Close(childFD)
		if errors.Is(e,ErrDenied) || errors.Is(e,ErrNotFound) { continue }
		if e != nil { return DirectoryPage{},e }
		page.Entries = append(page.Entries,entry)
	}
	after,err := dirVersion(fd)
	if err != nil { return DirectoryPage{},err }
	if after != ver { return DirectoryPage{},ErrConflict }
	if err = s.recheckShare(root); err != nil { return DirectoryPage{},err }
	check,err := dirAt(root,name)
	if err != nil { return DirectoryPage{},err }
	same := sameFD(fd,check)
	unix.Close(check)
	if !same { return DirectoryPage{},ErrConflict }
	if err = s.check(ctx,op); err != nil { return DirectoryPage{},err }
	if index < len(names) {
		page.NextCursor,err = s.encodeCursor(name,ver,index)
		if err != nil { return DirectoryPage{},err }
	}
	return page,nil
}

func parentAt(root int,name string) (int,string,error) {
	dir,base := path.Split(name)
	if len(dir)>0 { dir = dir[:len(dir)-1] }
	fd,err := dirAt(root,dir)
	return fd,base,err
}

func recheckParent(root,parent int,name string) error {
	fd,_,err := parentAt(root,name)
	if err != nil { return err }
	defer unix.Close(fd)
	if !sameFD(fd,parent) { return ErrConflict }
	return nil
}

func mutationError(err error) error {
	switch {
	case err == nil: return nil
	case errors.Is(err,unix.EEXIST),errors.Is(err,unix.ENOTEMPTY),errors.Is(err,unix.EISDIR),errors.Is(err,unix.ENOTDIR),errors.Is(err,unix.EBUSY):
		return ErrConflict
	case errors.Is(err,unix.ENOSPC),errors.Is(err,unix.EDQUOT),errors.Is(err,unix.EFBIG):
		return ErrLimit
	case errors.Is(err,unix.EROFS): return ErrDenied
	case errors.Is(err,unix.EOPNOTSUPP),errors.Is(err,unix.ENOSYS),errors.Is(err,unix.EINVAL):
		return ErrUnsupported
	default: return objectError(err)
	}
}

func uncertainMutation(err error) bool {
	return errors.Is(err,unix.EIO) || errors.Is(err,unix.ESTALE) || errors.Is(err,unix.ETIMEDOUT) || errors.Is(err,unix.EINTR)
}

func syncDirectory(fd int) error {
	if err := unix.Fsync(fd); err != nil { return mutationError(err) }
	return nil
}

func finalizeReservation(f func(MutationOutcome) error, outcome MutationOutcome, err error) error {
	if f == nil { return err }
	if e := f(outcome); e != nil {
		if outcome.Published || outcome.Uncertain { return ErrPublicationUncertain }
		return ErrUnavailable
	}
	return err
}
