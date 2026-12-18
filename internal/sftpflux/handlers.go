package sftpflux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/storage"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/transfer"
	"github.com/pkg/sftp"
)
type handlers struct{
	ctx context.Context
	a transfer.Admission
	m *transfer.Manager
	mu sync.Mutex
	handles,limit int
}
func(h *handlers) acquire()bool{h.mu.Lock();defer h.mu.Unlock();if h.handles>=h.limit{return false};h.handles++;return true}
func(h *handlers) release(){h.mu.Lock();defer h.mu.Unlock();h.handles--}
func publicError(e error)error{
	switch{
	case e==nil:return nil
	case errors.Is(e,storage.ErrDenied),errors.Is(e,store.ErrDenied),errors.Is(e,storage.ErrInvalidPath):return os.ErrPermission
	case errors.Is(e,storage.ErrNotFound),errors.Is(e,store.ErrNotFound):return os.ErrNotExist
	case errors.Is(e,storage.ErrUnsupported):return sftp.ErrSSHFxOpUnsupported
	default:return errors.New("file operation failed")
	}
}
func shareName(p string)(string,error){
	if !strings.HasPrefix(p,"/"){return "",os.ErrPermission}
	name:=strings.TrimPrefix(p,"/")
	if !connectivity.ValidFileRelativePath(name){return "",os.ErrPermission};return name,nil
}
func(h *handlers) Fileread(r *sftp.Request)(io.ReaderAt,error){
	name,e:=shareName(r.Filepath);if e!=nil||name==""{return nil,os.ErrPermission}
	if !h.acquire(){return nil,publicError(storage.ErrBusy)}
	var meta storage.Metadata
	_,e=h.m.StreamFile(h.ctx,h.a,name,func(v storage.Metadata)(int64,int64,io.Writer,error){meta=v;return 0,0,nil,nil})
	if e!=nil{h.release();return nil,publicError(e)}
	return &readHandle{h:h,name:name,meta:meta},nil
}
type readHandle struct{h *handlers;name string;meta storage.Metadata;once sync.Once}
func(r *readHandle) Close()error{r.once.Do(r.h.release);return nil}
type sliceWriter struct{ dst []byte;n int }
func(w *sliceWriter) Write(p []byte)(int,error){n:=copy(w.dst[w.n:],p);w.n+=n;if n!=len(p){return n,io.ErrShortWrite};return n,nil}
func(r *readHandle) ReadAt(p []byte,offset int64)(int,error){
	if offset<0||len(p)>maxPacket{return 0,os.ErrPermission}
	w:=&sliceWriter{dst:p}
	_,e:=r.h.m.StreamFile(r.h.ctx,r.h.a,r.name,func(meta storage.Metadata)(int64,int64,io.Writer,error){
		if meta!=r.meta{return 0,0,nil,storage.ErrConflict}
		if offset>=meta.Size{return 0,0,nil,io.EOF}
		return offset,min(int64(len(p)),meta.Size-offset),w,nil
	})
	if errors.Is(e,io.EOF){return 0,io.EOF};if e!=nil{return 0,publicError(e)}
	if w.n<len(p){return w.n,io.EOF};return w.n,nil
}
func(h *handlers) Filewrite(r *sftp.Request)(io.WriterAt,error){
	flags:=r.Pflags()
	if !flags.Write||flags.Read||flags.Append||(!flags.Trunc&&!flags.Excl)||flags.Excl&&!flags.Creat{return nil,sftp.ErrSSHFxOpUnsupported}
	name,e:=shareName(r.Filepath);if e!=nil||name==""{return nil,os.ErrPermission}
	if !h.acquire(){return nil,publicError(storage.ErrBusy)}
	success:=false;defer func(){if !success{h.release()}}()
	options:=transfer.UploadOptions{Name:name}
	// A replacement requires a separately authorized stat to obtain the
	// exact version. Without stat, create-only is safe; an existing target
	// will fail atomic publication rather than silently being overwritten.
	entry,e:=h.m.Stat(h.ctx,h.a,name)
	switch{
	case e==nil:
		if flags.Excl||entry.Directory||!flags.Trunc{return nil,publicError(storage.ErrConflict)}
		options.Overwrite=true;options.ExpectedVersion=entry.Metadata.Version
	case errors.Is(e,storage.ErrNotFound),errors.Is(e,store.ErrNotFound):
		if !flags.Creat{return nil,os.ErrNotExist}
	case errors.Is(e,storage.ErrDenied),errors.Is(e,store.ErrDenied):
		if !flags.Creat{return nil,os.ErrPermission}
	default:return nil,publicError(e)
	}
	u,e:=h.m.StartUpload(h.ctx,h.a,options);if e!=nil{return nil,publicError(e)}
	success=true;return &writeHandle{h:h,id:u.ID},nil
}
type writeHandle struct{
	h *handlers
	id string
	mu sync.Mutex
	offset int64
	failed,closed bool
}
func(w *writeHandle) WriteAt(p []byte,offset int64)(int,error){
	w.mu.Lock();defer w.mu.Unlock()
	if w.closed||w.failed{return 0,publicError(storage.ErrConflict)}
	if offset!=w.offset||len(p)>maxPacket{w.failed=true;return 0,publicError(storage.ErrConflict)}
	if len(p)==0{return 0,nil}
	_,e:=w.h.m.AppendSFTP(w.h.ctx,w.h.a,w.id,offset,int64(len(p)),bytes.NewReader(p))
	if e!=nil{w.failed=true;return 0,publicError(e)}
	w.offset+=int64(len(p));return len(p),nil
}
func(w *writeHandle) TransferError(error){w.mu.Lock();w.failed=true;w.mu.Unlock()}
func(w *writeHandle) Close()error{
	w.mu.Lock();defer w.mu.Unlock()
	if w.closed{return nil};w.closed=true;defer w.h.release()
	if !w.failed&&w.h.ctx.Err()==nil{
		if _,e:=w.h.m.Commit(w.h.ctx,w.h.a,w.id);e==nil{return nil}else{w.failed=true}
	}
	// Never turn a disconnect, failed chunk, or ambiguous commit into a
	// successful close. Cleanup may retain a revoked/uncertain reservation.
	ctx,cancel:=context.WithTimeout(context.WithoutCancel(w.h.ctx),5*time.Second);defer cancel()
	_ = w.h.m.Cancel(ctx,w.h.a,w.id)
	return publicError(storage.ErrConflict)
}
func(h *handlers) Filecmd(r *sftp.Request)error{
	name,e:=shareName(r.Filepath);if e!=nil||name==""{return os.ErrPermission}
	op:=storage.FileOperation{Name:name}
	switch r.Method{
	case "Mkdir":op.Operation=connectivity.FileMkdir
	case "Rmdir":op.Operation=connectivity.FileRmdir
	case "Remove":op.Operation=connectivity.FileDelete
	case "Rename":
		op.Operation=connectivity.FileRename;op.Destination,e=shareName(r.Target);if e!=nil||op.Destination==""{return os.ErrPermission}
	default:return sftp.ErrSSHFxOpUnsupported
	}
	return publicError(h.m.Mutate(h.ctx,h.a,op))
}
func(h *handlers) PosixRename(*sftp.Request)error{return sftp.ErrSSHFxOpUnsupported}
type info struct{entry storage.DirectoryEntry}
func(i info)Name()string{if i.entry.Name==""{return "/"};return path.Base(i.entry.Name)}
func(i info)Size()int64{return i.entry.Metadata.Size}
func(i info)Mode()os.FileMode{if i.entry.Directory{return os.ModeDir|0700};return 0600}
func(i info)ModTime()time.Time{return i.entry.Metadata.Modified}
func(i info)IsDir()bool{return i.entry.Directory}
func(i info)Sys()any{return nil}
type singleInfo struct{info os.FileInfo}
func(s singleInfo) ListAt(out []os.FileInfo,offset int64)(int,error){if offset!=0||len(out)==0{return 0,io.EOF};out[0]=s.info;return 1,io.EOF}
func(h *handlers) Filelist(r *sftp.Request)(sftp.ListerAt,error){
	name,e:=shareName(r.Filepath);if e!=nil{return nil,e}
	switch r.Method{
	case "Stat","Lstat":
		entry,e:=h.m.Stat(h.ctx,h.a,name);if e!=nil{return nil,publicError(e)}
		return singleInfo{info{entry}},nil
	case "List":
		if !h.acquire(){return nil,publicError(storage.ErrBusy)}
		entry,e:=h.m.Stat(h.ctx,h.a,name)
		if e!=nil||!entry.Directory{h.release();if e==nil{e=storage.ErrDenied};return nil,publicError(e)}
		return &dirHandle{h:h,name:name},nil
	default:return nil,sftp.ErrSSHFxOpUnsupported
	}
}
type dirHandle struct{h *handlers;name,cursor string;offset int64;done bool;once sync.Once}
func(d *dirHandle) Close()error{d.once.Do(d.h.release);return nil}
func(d *dirHandle) ListAt(out []os.FileInfo,offset int64)(int,error){
	if d.done{return 0,io.EOF};if offset!=d.offset||len(out)==0{return 0,os.ErrPermission}
	page,e:=d.h.m.List(d.h.ctx,d.h.a,d.name,d.cursor,min(len(out),storage.MaxDirectoryPage))
	if e!=nil{return 0,publicError(e)}
	for n,entry:=range page.Entries{out[n]=info{entry}}
	n:=len(page.Entries);d.offset+=int64(n);d.cursor=page.NextCursor;d.done=d.cursor==""
	if d.done{return n,io.EOF};return n,nil
}
func(h *handlers) RealPath(raw string)(string,error){
	if strings.Contains(raw,"\\"){return "",os.ErrPermission}
	canonical:=path.Clean("/"+strings.TrimPrefix(raw,"/"))
	name,e:=shareName(canonical);if e!=nil{return "",e}
	if _,e=h.m.Stat(h.ctx,h.a,name);e!=nil{return "",publicError(e)}
	return canonical,nil
}
