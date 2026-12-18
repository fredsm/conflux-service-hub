package runtime

import (
	"context"
	"errors"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

type PreparedFile struct {
	Settings flux.FileSettings
	Configuration FilePins
}
type FilePins struct { ShareID,StorageID string;ShareRevision,StorageRevision int64 }
type FileResolver func(context.Context,flux.Definition)(FilePins,error)
type FileFactory func(flux.Definition,PreparedFile)(Instance,error)

func(l *Library) RegisterFile(resolver FileResolver,factory FileFactory)error{
	if resolver==nil||factory==nil{return errors.New("file resolver and factory required")}
	l.mu.Lock();defer l.mu.Unlock()
	if l.fileFactory!=nil{return errors.New("file service already registered")}
	l.fileResolver=resolver;l.fileFactory=factory
	c:=l.catalog[flux.FileServiceType];c.Available=true;l.catalog[flux.FileServiceType]=c
	return nil
}
func(l *Library) PrepareFile(ctx context.Context,d flux.Definition)(PreparedFile,error){
	settings,e:=flux.FileSettingsFor(d);if e!=nil||!flux.IsFileServiceType(d.Type){return PreparedFile{},flux.ErrFileSettings}
	l.mu.RLock();resolver:=l.fileResolver;if d.Type==flux.SFTPType{resolver=l.sftpResolver};if d.Type==flux.WebDAVType{resolver=l.davResolver};l.mu.RUnlock()
	if resolver==nil{return PreparedFile{},errors.New("file service unavailable")}
	p:=PreparedFile{Settings:settings}
	// Disabled desired instances do not require a live filesystem capability.
	if !d.Enabled{return p,nil}
	p.Configuration,e=resolver(ctx,d)
	if e!=nil{return PreparedFile{},e}
	if p.Configuration.ShareID!=settings.ShareID||p.Configuration.ShareRevision<1||p.Configuration.StorageRevision<1{return PreparedFile{},flux.ErrFileSettings}
	return p,nil
}

func(l *Library) RegisterSFTP(resolver FileResolver,factory FileFactory)error{
	if resolver==nil||factory==nil{return errors.New("SFTP resolver and factory required")}
	l.mu.Lock();defer l.mu.Unlock()
	if l.sftpFactory!=nil{return errors.New("SFTP already registered")}
	l.sftpResolver=resolver;l.sftpFactory=factory
	c:=l.catalog[flux.SFTPType];c.Available=true;l.catalog[flux.SFTPType]=c
	return nil
}

func(l *Library) RegisterWebDAV(resolver FileResolver,factory FileFactory)error{
 if resolver==nil||factory==nil{return errors.New("WebDAV resolver and factory required")}
 l.mu.Lock();defer l.mu.Unlock()
 if l.davFactory!=nil{return errors.New("WebDAV already registered")}
 l.davResolver=resolver;l.davFactory=factory
 capability:=l.catalog[flux.WebDAVType];capability.Available=true;l.catalog[flux.WebDAVType]=capability
 return nil
}
