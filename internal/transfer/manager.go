// Package transfer owns bounded, restart-safe file transfer state. It is
// internal to CONFLUX and never authenticates a network client by itself.
package transfer

import (
	"context"
	"crypto/rand"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"encoding/hex"
	"errors"
	"io"
	"path/filepath"
	"sync"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/storage"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

const (
	MaxActiveTransfers=64
	MaxChunkBytes int64=64<<20
	BufferBytes=64<<10
)

type Admission struct {
	Actor store.FileTransferActor
	Authorize storage.FileAuthorizer
}

type UploadOptions struct {
	Name string
	ExpectedBytes int64
	ExpectedSHA256 []byte
	Overwrite bool
	ExpectedVersion string
}

// Status deliberately excludes staging paths, credential identity and
// filesystem identities. Only Owned status may be returned by adapters.
type Status struct {
	ID string
	State string
	ExpectedBytes int64
	ReceivedBytes int64
	ExpiresAt int64
}
func status(u store.FileUpload)Status{return Status{u.ID,u.State,u.ExpectedBytes,u.ReceivedBytes,u.ExpiresAt}}

type Progress struct{ Bytes int64; Duration time.Duration }

type Manager struct{
	db *store.Store
	storage *storage.Service
	spool spool
	mu sync.Mutex
	active map[string]string
	perFlux map[string]int
	closed bool
	done chan struct{}
	closeErr error
	now func()time.Time
	cursorKey [32]byte
 publicationHook func()
 metrics transferMetrics
}

func New(ctx context.Context,db *store.Store,service *storage.Service,spoolPath string)(*Manager,error){
	return NewWithPublicationHook(ctx,db,service,spoolPath,nil)
}
// The immutable hook belongs to the process owner, not protocol callers.
func NewWithPublicationHook(ctx context.Context,db *store.Store,service *storage.Service,spoolPath string,hook func())(*Manager,error){
 abs,e:=filepath.Abs(spoolPath);if e!=nil||db==nil||service==nil||!service.ProtectsTransferSpool(filepath.ToSlash(abs)){return nil,storage.ErrDenied}
	disk,e:=openSpool(abs);if e!=nil{return nil,e}
	m:=&Manager{db:db,storage:service,spool:disk,active:map[string]string{},perFlux:map[string]int{},done:make(chan struct{}),now:time.Now,publicationHook:hook}
	if _,e=rand.Read(m.cursorKey[:]);e!=nil{disk.close();return nil,storage.ErrUnavailable}
	if e=m.recover(ctx);e!=nil{disk.close();return nil,e}
	return m,nil
}

func randomID()(string,error){var b [16]byte;if _,e:=rand.Read(b[:]);e!=nil{return "",storage.ErrUnavailable};return hex.EncodeToString(b[:]),nil}

func(m *Manager) enter(id,flux string,limit int)error{
	m.mu.Lock();defer m.mu.Unlock()
	if m.closed{return storage.ErrUnavailable}
	if _,ok:=m.active[id];ok||len(m.active)>=MaxActiveTransfers||m.perFlux[flux]>=limit{return storage.ErrBusy}
	m.active[id]=flux;m.perFlux[flux]++;return nil
}
func(m *Manager) leave(id string){
	m.mu.Lock();defer m.mu.Unlock()
	if f,ok:=m.active[id];ok{delete(m.active,id);m.perFlux[f]--;if m.perFlux[f]==0{delete(m.perFlux,f)}}
	m.finishClose()
}
func(m *Manager) finishClose(){
	if m.closed&&len(m.active)==0{
		select{case <-m.done:return;default:}
		m.closeErr=m.spool.close();close(m.done)
	}
}
func(m *Manager) Close(ctx context.Context)error{
	m.mu.Lock();m.closed=true;m.finishClose();m.mu.Unlock()
	select{case <-m.done:return m.closeErr;case <-ctx.Done():return ctx.Err()}
}

func(m *Manager) admit(ctx context.Context,a Admission,op storage.FileOperation)(store.FileTransferPlan,error){
	if a.Authorize==nil{return store.FileTransferPlan{},storage.ErrDenied}
	if e:=ctx.Err();e!=nil{return store.FileTransferPlan{},e}
	if e:=a.Authorize(ctx,op);e!=nil{return store.FileTransferPlan{},e}
	return m.db.CheckFileTransfer(ctx,a.Actor,op,m.now())
}
func(m *Manager) owned(ctx context.Context,a Admission,id string)(store.FileUpload,store.FileTransferPlan,error){
	u,p,e:=m.db.OwnedFileUpload(ctx,id,a.Actor,m.now());if e!=nil{return store.FileUpload{},p,e}
	if _,e=m.admit(ctx,a,u.Operation());e!=nil{return store.FileUpload{},p,e};return u,p,nil
}

func(m *Manager) scope(a Admission,p store.FileTransferPlan,identity string,reserve storage.FileReservation)(storage.FileScope,error){
	guard:=func(ctx context.Context,op storage.FileOperation)error{_,e:=m.admit(ctx,a,op);if errors.Is(e,store.ErrDenied)||errors.Is(e,store.ErrNotFound){return storage.ErrDenied};return e}
	if reserve==nil{reserve=func(context.Context,storage.ReservationRequest)(func(storage.MutationOutcome)error,error){return nil,storage.ErrDenied}}
	if identity!=""{return m.storage.PrepareFilesPinned(p.Storage,p.Share,guard,reserve,identity)}
	encoded,e:=json.Marshal(a.Actor);if e!=nil{return nil,storage.ErrUnavailable}
	mac:=hmac.New(sha256.New,m.cursorKey[:]);mac.Write(encoded)
	return m.storage.PrepareFilesWithCursor(p.Storage,p.Share,guard,reserve,mac.Sum(nil))
}

func(m *Manager) capacity(ctx context.Context,p store.FileTransferPlan,expected string)(storage.Accounting,store.FileCapacity,error){
	info,e:=m.storage.InspectAccounting(ctx,p.Storage,p.Share,false);if e!=nil{return info,store.FileCapacity{},e}
	if expected!=""&&info.Identity!=expected{return info,store.FileCapacity{},storage.ErrConflict}
	free,e:=m.spool.available();if e!=nil{return info,store.FileCapacity{},e}
	return info,store.FileCapacity{SpoolAvailable:free,StorageAvailable:safeAvailable(info.FreeBytes,info.TotalBytes)},nil
}
func(m *Manager) quota(ctx context.Context,a Admission,p store.FileTransferPlan,op storage.FileOperation,info storage.Accounting)error{
	q,e:=m.db.FileQuota(ctx,a.Actor.ShareID)
	if e==nil{
		if q.Dirty{return storage.ErrConflict}
		if q.ShareRevision==a.Actor.ShareRevision{
			if q.Identity!=info.Identity{return storage.ErrConflict};return nil
		}
	}else if !errors.Is(e,store.ErrNotFound){return e}
	snapshot,e:=m.storage.InspectAccounting(ctx,p.Storage,p.Share,true);if e!=nil{return e}
	if snapshot.Identity!=info.Identity{return storage.ErrConflict}
	return m.db.ReconcileFileQuota(ctx,a.Actor,op,snapshot,m.now())
}

func(m *Manager) StartUpload(ctx context.Context,a Admission,o UploadOptions)(out Status,err error){
 defer func(){m.observe(a.Actor.Protocol,"start",0,err)}()
 if a.Actor.Protocol=="sftp"&&o.ExpectedBytes!=0{return Status{},storage.ErrDenied}
	op:=connectivity.FileCreate;if o.Overwrite{op=connectivity.FileOverwrite}
	u:=store.FileUpload{Actor:a.Actor,Name:o.Name,ExpectedBytes:o.ExpectedBytes,ExpectedSHA256:o.ExpectedSHA256,Overwrite:o.Overwrite,DestinationVersion:o.ExpectedVersion}
	p,e:=m.admit(ctx,a,storage.FileOperation{Operation:op,Name:o.Name});if e!=nil{return Status{},e}
	if o.ExpectedBytes<0||o.ExpectedBytes>p.Settings.MaxFileBytes{return Status{},storage.ErrLimit}
	u.ID,e=randomID();if e!=nil{return Status{},e};u.StagingID,e=randomID();if e!=nil{return Status{},e}
	if e=m.enter(u.ID,a.Actor.FluxID,p.Settings.MaxConcurrentTransfers);e!=nil{return Status{},e};defer m.leave(u.ID)
 ctx,cancel:=timeout(ctx,p);defer cancel()
	info,_,e:=m.capacity(ctx,p,"");if e!=nil{return Status{},e}
	if e=m.quota(ctx,a,p,u.Operation(),info);e!=nil{return Status{},e}
	info,cap,e:=m.capacity(ctx,p,info.Identity);if e!=nil{return Status{},e}
	u.StorageIdentity=info.Identity
	u,e=m.db.ReserveFileUpload(ctx,u,cap,m.now());if e!=nil{return Status{},e}
	f,e:=m.spool.create(u.StagingID);if e==nil{e=f.Sync();closeErr:=f.Close();if e==nil{e=closeErr}}
	if e!=nil{m.stopAndClean(u,"failed");return Status{},storage.ErrUnavailable}
	return status(u),nil
}

func(m *Manager) Status(ctx context.Context,a Admission,id string)(Status,error){
	u,_,e:=m.owned(ctx,a,id);if e!=nil{return Status{},e};return status(u),nil
}

func terminal(s string)bool{return s=="completed"||s=="canceled"||s=="expired"||s=="failed"}

func(m *Manager) clean(ctx context.Context,u store.FileUpload)error{
	if !terminal(u.State){return storage.ErrConflict}
	if e:=m.spool.remove(u.StagingID);e!=nil{return e}
	return m.db.ReleaseFileUpload(ctx,u.ID)
}

func(m *Manager) stopAndClean(u store.FileUpload,state string)error{
	ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
	if e:=m.db.StopFileUpload(ctx,u.ID,state,m.now());e!=nil{return e}
	u,e:=m.db.FileUpload(ctx,u.ID);if e!=nil{return e}
	if terminal(u.State){return m.clean(ctx,u)};return nil
}

func resumable(p store.FileTransferPlan,u store.FileUpload)bool{return u.Actor.Protocol=="https"&&p.Settings.ResumeRetentionSeconds>0}

func(m *Manager) Cancel(ctx context.Context,a Admission,id string)(err error){
 defer func(){m.observe(a.Actor.Protocol,"cancel",0,err)}()
	u,p,e:=m.owned(ctx,a,id);if e!=nil{return e}
	if e=m.enter(id,a.Actor.FluxID,p.Settings.MaxConcurrentTransfers);e!=nil{return e};defer m.leave(id)
	u,_,e=m.owned(ctx,a,id);if e!=nil{return e}
	if u.State=="completed"||u.State=="committing"{return storage.ErrConflict}
	return m.stopAndClean(u,"canceled")
}

// streamExact uses one bounded buffer and checks cancellation/idle/total
// deadlines around I/O. The transport must make blocked Reader/Writer calls
// deadline-aware; this helper never launches a goroutine that may leak.
func streamExact(ctx context.Context,dst io.Writer,src io.Reader,n int64,idle time.Duration,guard func()error)(Progress,error){
	start,last,checked:=time.Now(),time.Now(),time.Now()
	var written int64;buf:=make([]byte,BufferBytes)
	result:=func(e error)(Progress,error){return Progress{Bytes:written,Duration:time.Since(start)},e}
	for written<n{
		if e:=ctx.Err();e!=nil{return result(e)}
		if time.Since(last)>idle{return result(context.DeadlineExceeded)}
		if time.Since(checked)>=time.Second&&guard!=nil{if e:=guard();e!=nil{return result(e)};checked=time.Now()}
		k:=int(min(int64(len(buf)),n-written))
		count,e:=src.Read(buf[:k])
		if count<0||count>k{return result(storage.ErrUnavailable)}
		if time.Since(last)>idle{return result(context.DeadlineExceeded)}
		if x:=ctx.Err();x!=nil{return result(x)}
		if count>0{
			w,x:=dst.Write(buf[:count]);if w<0||w>count{return result(storage.ErrUnavailable)};written+=int64(w)
			if x!=nil{return result(x)};if w!=count{return result(io.ErrShortWrite)}
			if time.Since(last)>idle{return result(context.DeadlineExceeded)};last=time.Now()
		}else if e==nil{return result(io.ErrNoProgress)}
		if e!=nil{if errors.Is(e,io.EOF)&&written==n{break};if errors.Is(e,io.EOF){e=io.ErrUnexpectedEOF};return result(e)}
	}
	if e:=ctx.Err();e!=nil{return result(e)}
	if guard!=nil{if e:=guard();e!=nil{return result(e)}}
	return result(nil)
}

func timeout(ctx context.Context,p store.FileTransferPlan)(context.Context,context.CancelFunc){
	return context.WithTimeout(ctx,time.Duration(p.Settings.MaxDurationSeconds)*time.Second)
}

func(m *Manager) Download(ctx context.Context,a Admission,name string,offset,length int64,dst io.Writer)(progress Progress,err error){
 defer func(){m.observe(a.Actor.Protocol,"read",progress.Bytes,err)}()
	op:=storage.FileOperation{Operation:connectivity.FileRead,Name:name}
	p,e:=m.admit(ctx,a,op);if e!=nil{return Progress{},e}
	if dst==nil||offset<0||length<0||length>p.Settings.MaxFileBytes{return Progress{},storage.ErrLimit}
	id,e:=randomID();if e!=nil{return Progress{},e}
	if e=m.enter(id,a.Actor.FluxID,p.Settings.MaxConcurrentTransfers);e!=nil{return Progress{},e};defer m.leave(id)
	ctx,cancel:=timeout(ctx,p);defer cancel()
	f,e:=m.scope(a,p,"",nil);if e!=nil{return Progress{},e}
	obj,e:=f.Open(ctx,name);if e!=nil{return Progress{},e};defer obj.Close()
	size:=obj.Metadata().Size;if offset>size||length>size-offset{return Progress{},storage.ErrLimit}
	return streamExact(ctx,dst,io.NewSectionReader(obj,offset,length),length,time.Duration(p.Settings.IdleSeconds)*time.Second,func()error{_,e:=m.admit(ctx,a,op);return e})
}
