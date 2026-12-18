//go:build linux

package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"golang.org/x/sys/unix"
)

const maxInventoryEntries = 100000

// Inventory is explicitly bounded and excludes only the exact, verified
// service-owned internal staging directory. Unknown objects fail closed
// rather than under-counting externally created storage.
func inspectAccounting(ctx context.Context,s *fileScope,inventory bool)(Accounting,error) {
	if err:=ctx.Err();err!=nil{return Accounting{},err}
	s.service.fileMu.Lock();defer s.service.fileMu.Unlock()
	fd,err:=s.openShare();if err!=nil{return Accounting{},err};defer unix.Close(fd)
	id,err:=identity(fd);if err!=nil{return Accounting{},err}
	var stat unix.Statfs_t
	if unix.Fstatfs(fd,&stat)!=nil || stat.Bsize<=0 || stat.Blocks>uint64(1<<63-1)/uint64(stat.Bsize) || stat.Bavail>stat.Blocks {return Accounting{},ErrUnavailable}
	a:=Accounting{Identity:id.String(),Device:fmt.Sprintf("%d",id.dev),
		FreeBytes:int64(stat.Bavail)*int64(stat.Bsize),TotalBytes:int64(stat.Blocks)*int64(stat.Bsize)}
	if inventory {
		if err=inventoryDir(ctx,fd,0,&a);err!=nil{return Accounting{},err}
	}
	if err=s.recheckShare(fd);err!=nil{return Accounting{},err}
	return a,nil
}

func inventoryDir(ctx context.Context,fd,depth int,a *Accounting)error {
	if depth>64{return ErrLimit}
	before,err:=dirVersion(fd);if err!=nil{return err}
	scan,err:=secureAt(fd,".",unix.O_DIRECTORY|unix.O_RDONLY);if err!=nil{return err}
	dir:=os.NewFile(uintptr(scan),"quota-inventory");defer dir.Close()
	for {
		if err=ctx.Err();err!=nil{return err}
		names,e:=dir.Readdirnames(128);if e!=nil&&!errors.Is(e,io.EOF){return ErrUnavailable}
		for _,name:=range names {
			if name==connectivity.FileStagingName {
				// Only our private directory is excluded. An unrelated reserved
				// object must not silently evade accounting.
				internal,e:=secureAt(fd,name,unix.O_RDONLY|unix.O_DIRECTORY)
				if e!=nil{return e}
				var st unix.Stat_t
				e=unix.Fstat(internal,&st);unix.Close(internal)
				if e!=nil||st.Uid!=uint32(os.Geteuid())||st.Mode&0777!=0700{return ErrDenied}
				continue
			}
			if !connectivity.ValidFileRelativePath(name){return ErrDenied}
			entry,e:=entryAtKnownInventory(fd,name);if e!=nil{return e}
			a.Files++;if a.Files>maxInventoryEntries{return ErrLimit}
			if entry.Directory {
				child,e:=secureAt(fd,name,unix.O_RDONLY|unix.O_DIRECTORY);if e!=nil{return e}
				e=inventoryDir(ctx,child,depth+1,a);unix.Close(child);if e!=nil{return e}
			} else {
				if entry.Metadata.Size<0||entry.Metadata.Size>(1<<50)-a.Bytes{return ErrLimit}
				a.Bytes+=entry.Metadata.Size
			}
		}
		if errors.Is(e,io.EOF)||len(names)==0{break}
	}
	after,err:=dirVersion(fd);if err!=nil{return err};if before!=after{return ErrConflict};return nil
}

func entryAtKnownInventory(fd int,name string)(DirectoryEntry,error) {
	child,err:=secureAt(fd,name,unix.O_PATH);if err!=nil{return DirectoryEntry{},err};defer unix.Close(child)
	return entryFD(child,name)
}
