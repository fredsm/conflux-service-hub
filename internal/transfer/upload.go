package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/storage"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func alignSpool(f *os.File,offset int64)error{
	st,e:=f.Stat();if e!=nil{return storage.ErrUnavailable}
	if st.Size()<offset{return storage.ErrConflict}
	if st.Size()>offset{
		if e=f.Truncate(offset);e!=nil{return storage.ErrUnavailable}
		if e=f.Sync();e!=nil{return storage.ErrUnavailable}
	}
	if _,e=f.Seek(offset,io.SeekStart);e!=nil{return storage.ErrUnavailable};return nil
}

func(m *Manager) Append(ctx context.Context,a Admission,id string,offset,length int64,src io.Reader)(result Status,err error){
 defer func(){m.observe(a.Actor.Protocol,"chunk",length,err)}()
 if a.Actor.Protocol=="sftp"{return Status{},storage.ErrDenied}
 return m.append(ctx,a,id,offset,length,src,false)
}
func(m *Manager) AppendSFTP(ctx context.Context,a Admission,id string,offset,length int64,src io.Reader)(result Status,err error){
 defer func(){m.observe(a.Actor.Protocol,"chunk",length,err)}()
	if a.Actor.Protocol!="sftp"{return Status{},storage.ErrDenied}
	return m.append(ctx,a,id,offset,length,src,true)
}
func(m *Manager) append(ctx context.Context,a Admission,id string,offset,length int64,src io.Reader,growing bool)(Status,error){
	u,p,e:=m.owned(ctx,a,id);if e!=nil{return Status{},e}
	if src==nil||length<1||length>MaxChunkBytes{return Status{},storage.ErrLimit}
	if e=m.enter(id,a.Actor.FluxID,p.Settings.MaxConcurrentTransfers);e!=nil{return Status{},e};defer m.leave(id)
	ctx,cancel:=timeout(ctx,p);defer cancel()
	u,p,e=m.owned(ctx,a,id);if e!=nil{return Status{},e}
	if u.ReceivedBytes!=offset||(!growing&&length>u.ExpectedBytes-offset)||
		(u.State!="created"&&u.State!="receiving"&&u.State!="interrupted")||
		(u.State=="interrupted"&&!resumable(p,u)){return Status{},storage.ErrConflict}
	_,cap,e:=m.capacity(ctx,p,u.StorageIdentity);if e!=nil{return Status{},e}
	q,e:=m.db.FileQuota(ctx,u.Actor.ShareID);if e!=nil{return Status{},e}
	if q.Dirty||q.ShareRevision!=u.Actor.ShareRevision||q.Identity!=u.StorageIdentity{return Status{},storage.ErrConflict}
	if growing{
		u,e=m.db.ExtendSFTPFileUpload(ctx,id,a.Actor,offset,length,cap,m.now());if e!=nil{return Status{},e}
	}
	if cap.SpoolAvailable<length||cap.StorageAvailable<u.ExpectedBytes{return Status{},storage.ErrLimit}
	f,e:=m.spool.open(u.StagingID);if e!=nil{return Status{},e};defer f.Close()
	if e=alignSpool(f,offset);e!=nil{return Status{},e}
	_,e=streamExact(ctx,f,src,length,time.Duration(p.Settings.IdleSeconds)*time.Second,func()error{_,e:=m.admit(ctx,a,u.Operation());return e})
	if e!=nil{
		// Never acknowledge a partial chunk. Durable offset is authoritative.
		if x:=alignSpool(f,offset);x!=nil{return Status{},x}
		state:="failed";if resumable(p,u){state="interrupted"}
		if x:=f.Close();x!=nil{return Status{},storage.ErrUnavailable}
		if x:=m.stopAndClean(u,state);x!=nil{return Status{},x}
		return Status{},e
	}
	if e=f.Sync();e!=nil{return Status{},storage.ErrUnavailable}
	if e=m.db.AdvanceFileUpload(ctx,id,a.Actor,offset,offset+length,m.now());e!=nil{
		// Commit errors can be ambiguous. Do not truncate the data until
		// the persisted offset is known. Recovery truncates any extra tail.
		return Status{},e
	}
	u.ReceivedBytes=offset+length;u.State="receiving"
	return status(u),nil
}

type UploadResult struct{ Metadata storage.Metadata; SHA256 [32]byte }

func(m *Manager) Commit(ctx context.Context,a Admission,id string)(result UploadResult,err error){
 defer func(){m.observe(a.Actor.Protocol,"commit",0,err)}()
	u,p,err:=m.owned(ctx,a,id);if err!=nil{return result,err}
	if err=m.enter(id,a.Actor.FluxID,p.Settings.MaxConcurrentTransfers);err!=nil{return result,err};defer m.leave(id)
	ctx,cancel:=timeout(ctx,p);defer cancel()
	u,p,err=m.owned(ctx,a,id);if err!=nil{return result,err}
	_,cap,err:=m.capacity(ctx,p,u.StorageIdentity);if err!=nil{return result,err}
	u,err=m.db.VerifyFileUpload(ctx,id,a.Actor,m.now());if err!=nil{return result,err}
	defer func(){
		// The storage callback is the authority for publication. In the
		// ambiguous case leave both the spool and journal intact.
		cleanup,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
		current,e:=m.db.FileUpload(cleanup,id);if e!=nil{if err==nil{err=storage.ErrPublicationUncertain};return}
		if current.State=="verifying"{
			state:="failed"
			// No publication barrier was established; explicitly abort.
			e=m.db.StopFileUpload(cleanup,id,state,m.now())
			if e==nil{current.State=state}
		}
		if e==nil&&terminal(current.State){e=m.clean(cleanup,current)}
		if e!=nil&&err==nil{err=storage.ErrPublicationUncertain}
	}()
	f,err:=m.spool.open(u.StagingID);if err!=nil{return result,err};defer f.Close()
	if err=alignSpool(f,u.ReceivedBytes);err!=nil{return result,err}
	if _,err=f.Seek(0,io.SeekStart);err!=nil{return result,storage.ErrUnavailable}
	reserve:=func(call context.Context,r storage.ReservationRequest)(func(storage.MutationOutcome)error,error){
		if e:=m.db.PrepareFileMutation(call,id,id,a.Actor,u.StorageIdentity,r,cap,m.now());e!=nil{return nil,e}
		return func(out storage.MutationOutcome)error{
			return m.finishMutation(id,id,a.Actor,r,out)
		},nil
	}
	scope,err:=m.scope(a,p,u.StorageIdentity,reserve);if err!=nil{return result,err}
	writer,err:=scope.BeginWrite(ctx,u.Name,storage.AtomicWriteOptions{ExpectedBytes:u.ExpectedBytes,Overwrite:u.Overwrite,ExpectedVersion:u.DestinationVersion})
	if err!=nil{return result,err};defer writer.Close()
	hash:=sha256.New()
	_,err=streamExact(ctx,io.MultiWriter(writer,hash),f,u.ExpectedBytes,time.Duration(p.Settings.IdleSeconds)*time.Second,func()error{_,e:=m.admit(ctx,a,u.Operation());return e})
	if err!=nil{return result,err}
	copy(result.SHA256[:],hash.Sum(nil))
	if len(u.ExpectedSHA256)>0&&!bytes.Equal(result.SHA256[:],u.ExpectedSHA256){return result,storage.ErrConflict}
	result.Metadata,err=writer.Commit(ctx)
	return result,err
}

// MarkInterrupted is called by an authenticated adapter when the underlying
// transfer ends unexpectedly. Non-resumable protocols discard the session.
func(m *Manager) MarkInterrupted(ctx context.Context,a Admission,id string)error{
	u,p,e:=m.owned(ctx,a,id);if e!=nil{return e}
	if e=m.enter(id,a.Actor.FluxID,p.Settings.MaxConcurrentTransfers);e!=nil{return e};defer m.leave(id)
	u,p,e=m.owned(ctx,a,id);if e!=nil{return e}
	if terminal(u.State)||u.State=="committing"{return storage.ErrConflict}
	state:="failed";if resumable(p,u){state="interrupted"}
	return m.stopAndClean(u,state)
}

// Mutate shares the same durable journal and quota barrier for metadata
// mutations. Data-copy adapters must use an admitted streaming transfer.
func(m *Manager) Mutate(ctx context.Context,a Admission,op storage.FileOperation)(err error){
 defer func(){m.observe(a.Actor.Protocol,"mutate",0,err)}()
	p,e:=m.admit(ctx,a,op);if e!=nil{return e}
	id,e:=randomID();if e!=nil{return e}
	if e=m.enter(id,a.Actor.FluxID,p.Settings.MaxConcurrentTransfers);e!=nil{return e};defer m.leave(id)
	ctx,cancel:=timeout(ctx,p);defer cancel()
	info,cap,e:=m.capacity(ctx,p,"");if e!=nil{return e}
	if e=m.quota(ctx,a,p,op,info);e!=nil{return e}
	reserve:=func(call context.Context,r storage.ReservationRequest)(func(storage.MutationOutcome)error,error){
		if r.Operation!=op{return nil,storage.ErrDenied}
		if e:=m.db.PrepareFileMutation(call,id,"",a.Actor,info.Identity,r,cap,m.now());e!=nil{return nil,e}
		return func(out storage.MutationOutcome)error{
			return m.finishMutation(id,"",a.Actor,r,out)
		},nil
	}
	if op.Operation=="copy"{return storage.ErrUnsupported}
	scope,e:=m.scope(a,p,info.Identity,reserve);if e!=nil{return e}
	return scope.Mutate(ctx,op)
}

func(m *Manager) recoverOne(ctx context.Context,u store.FileUpload)error{
	if terminal(u.State){return m.clean(ctx,u)}
	if u.State=="committing"{return nil} // May already be published; hold.
	if m.now().Unix()>=u.ExpiresAt{return m.stopAndClean(u,"expired")}
	_,p,e:=m.db.OwnedFileUpload(ctx,u.ID,u.Actor,m.now())
	if e!=nil{
		if errors.Is(e,store.ErrDenied)||errors.Is(e,store.ErrNotFound){return m.stopAndClean(u,"failed")}
		return e
	}
	if !resumable(p,u){return m.stopAndClean(u,"failed")}
	f,e:=m.spool.open(u.StagingID)
	if errors.Is(e,storage.ErrNotFound){return m.stopAndClean(u,"failed")}
	if e!=nil{return e}
	e=alignSpool(f,u.ReceivedBytes);f.Close()
	if errors.Is(e,storage.ErrConflict){return m.stopAndClean(u,"failed")}
	if e!=nil{return e}
	return m.db.StopFileUpload(ctx,u.ID,"interrupted",m.now())
}

// Invalidate even when durable journal finalization fails after publication.
// No client path, callback input or secret reaches cache diagnostics.
func(m *Manager) finishMutation(id,uploadID string,a store.FileTransferActor,r storage.ReservationRequest,out storage.MutationOutcome)error{
 if out.Published||out.Uncertain{
  if m.publicationHook!=nil{m.publicationHook()}
  m.observePublication(out)
 }
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 e:=m.db.FinishFileMutation(ctx,id,uploadID,a,r,out,m.now())
 if e!=nil{m.metrics.finalizationFailures.Add(1)}
 return e
}
