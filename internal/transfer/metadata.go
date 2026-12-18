package transfer

import (
	"context"
	"io"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/storage"
)

func(m *Manager) Stat(ctx context.Context,a Admission,name string)(storage.DirectoryEntry,error){
	p,e:=m.admit(ctx,a,storage.FileOperation{Operation:connectivity.FileStat,Name:name});if e!=nil{return storage.DirectoryEntry{},e}
	id,e:=randomID();if e!=nil{return storage.DirectoryEntry{},e}
	if e=m.enter(id,a.Actor.FluxID,p.Settings.MaxConcurrentTransfers);e!=nil{return storage.DirectoryEntry{},e};defer m.leave(id)
	ctx,cancel:=timeout(ctx,p);defer cancel()
	s,e:=m.scope(a,p,"",nil);if e!=nil{return storage.DirectoryEntry{},e}
	return s.StatEntry(ctx,name)
}
func(m *Manager) List(ctx context.Context,a Admission,name,cursor string,limit int)(storage.DirectoryPage,error){
	p,e:=m.admit(ctx,a,storage.FileOperation{Operation:connectivity.FileList,Name:name});if e!=nil{return storage.DirectoryPage{},e}
	id,e:=randomID();if e!=nil{return storage.DirectoryPage{},e}
	if e=m.enter(id,a.Actor.FluxID,p.Settings.MaxConcurrentTransfers);e!=nil{return storage.DirectoryPage{},e};defer m.leave(id)
	ctx,cancel:=timeout(ctx,p);defer cancel()
	s,e:=m.scope(a,p,"",nil);if e!=nil{return storage.DirectoryPage{},e}
	return s.List(ctx,name,cursor,limit)
}

// StreamFile obtains metadata and bytes from the SAME admitted descriptor.
// The callback selects a single bounded range and may return nil writer for HEAD.
func(m *Manager) StreamFile(ctx context.Context,a Admission,name string,selectRange func(storage.Metadata)(int64,int64,io.Writer,error))(progress Progress,err error){
 defer func(){m.observe(a.Actor.Protocol,"read",progress.Bytes,err)}()
	op:=storage.FileOperation{Operation:connectivity.FileRead,Name:name}
	p,e:=m.admit(ctx,a,op);if e!=nil{return Progress{},e}
	id,e:=randomID();if e!=nil{return Progress{},e}
	if e=m.enter(id,a.Actor.FluxID,p.Settings.MaxConcurrentTransfers);e!=nil{return Progress{},e};defer m.leave(id)
	ctx,cancel:=timeout(ctx,p);defer cancel()
	s,e:=m.scope(a,p,"",nil);if e!=nil{return Progress{},e}
	obj,e:=s.Open(ctx,name);if e!=nil{return Progress{},e};defer obj.Close()
	meta:=obj.Metadata()
	if meta.Size>p.Settings.MaxFileBytes{return Progress{},storage.ErrLimit}
	if _,e=m.admit(ctx,a,op);e!=nil{return Progress{},e}
	offset,length,dst,e:=selectRange(meta);if e!=nil{return Progress{},e}
	if offset<0||length<0||offset>meta.Size||length>meta.Size-offset{return Progress{},storage.ErrLimit}
	if dst==nil{return Progress{},nil}
	return streamExact(ctx,dst,io.NewSectionReader(obj,offset,length),length,time.Duration(p.Settings.IdleSeconds)*time.Second,func()error{_,e:=m.admit(ctx,a,op);return e})
}
