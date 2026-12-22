package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/storage"
)

type FileQuotaStatus struct {
	ShareRevision int64
	CommittedBytes,CommittedFiles int64
	PendingBytes,PendingFiles int64
	Dirty bool
	Identity string
}

func quotaKey(id string)string{return "file-quota-identity:"+id}

func quotaTx(ctx context.Context,tx *sql.Tx,id string)(FileQuotaStatus,error){
	var q FileQuotaStatus;var stamp string
	err:=tx.QueryRowContext(ctx,"SELECT share_revision,committed_bytes,committed_files,dirty FROM file_quota_usage WHERE share_id=?",id).Scan(&q.ShareRevision,&q.CommittedBytes,&q.CommittedFiles,&q.Dirty)
	if errors.Is(err,sql.ErrNoRows){return q,ErrNotFound};if err!=nil{return q,err}
	err=tx.QueryRowContext(ctx,"SELECT value FROM platform_settings WHERE key=?",quotaKey(id)).Scan(&stamp)
	if err!=nil{return q,err}
	_,q.Identity,_=strings.Cut(stamp,"/")
	err=tx.QueryRowContext(ctx,"SELECT COALESCE(sum(r.reserved_bytes),0),COALESCE(sum(r.reserved_files),0) FROM file_transfer_reservations r JOIN file_upload_sessions u ON u.id=r.upload_id WHERE u.share_id=?",id).Scan(&q.PendingBytes,&q.PendingFiles)
	return q,err
}
func(s *Store) FileQuota(ctx context.Context,id string)(FileQuotaStatus,error){
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return FileQuotaStatus{},e};defer tx.Rollback()
	q,e:=quotaTx(ctx,tx,id);if e!=nil{return q,e};return q,tx.Commit()
}

// ReconcileFileQuota accepts only a trusted, unfiltered filesystem inventory.
// No unresolved journal or reservation may be discarded to reset a quota.
func(s *Store) ReconcileFileQuota(ctx context.Context,a FileTransferActor,op storage.FileOperation,info storage.Accounting,now time.Time)error{
	if len(strings.Split(info.Identity,":"))!=3||info.Device==""||!strings.HasPrefix(info.Identity,info.Device+":")||info.Bytes<0||info.Bytes>1<<50||info.Files<0||info.Files>100000000{return ErrDenied}
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
	p,e:=checkFileTransferTx(ctx,tx,a,op,now);if e!=nil{return e};if !p.Share.Definition.Writable{return ErrDenied}
	existing,e:=quotaTx(ctx,tx,a.ShareID)
	if e==nil {
		if existing.Dirty{return ErrConflict}
		if existing.ShareRevision==a.ShareRevision {
			if existing.Identity!=info.Identity{return ErrConflict}
			return tx.Commit()
		}
	}else if !errors.Is(e,ErrNotFound){return e}
	var n int
	if e=tx.QueryRowContext(ctx,"SELECT EXISTS(SELECT 1 FROM file_transfer_reservations r JOIN file_upload_sessions u ON u.id=r.upload_id WHERE u.share_id=?)",a.ShareID).Scan(&n);e!=nil{return e};if n!=0{return ErrConflict}
	if e=tx.QueryRowContext(ctx,"SELECT EXISTS(SELECT 1 FROM file_mutation_journal WHERE share_id=? AND state IN ('prepared','published','reconcile'))",a.ShareID).Scan(&n);e!=nil{return e};if n!=0{return ErrConflict}
	// A managed write domain is one registered storage root per kernel
	// device. Separate shares under that same root are permitted. Another
	// resource on the device might be a bind alias; conservatively deny it.
	rows,e:=tx.QueryContext(ctx,"SELECT key,value FROM platform_settings WHERE key LIKE 'file-quota-identity:%'");if e!=nil{return e}
	for rows.Next(){
		var key,value string
		if e=rows.Scan(&key,&value);e!=nil{rows.Close();return e}
		if key==quotaKey(a.ShareID){continue}
		other,ident,ok:=strings.Cut(value,"/")
		if !ok || (strings.HasPrefix(ident,info.Device+":") && other!=a.StorageID) ||
			(strings.Split(ident,":")[0]==info.Device && strings.HasPrefix(ident,strings.Join(strings.Split(info.Identity,":")[:2],":")+":")) {
			rows.Close();return ErrConflict
		}
	}
	e=rows.Err();rows.Close();if e!=nil{return e}
	if _,e=tx.ExecContext(ctx,"INSERT INTO file_quota_usage(share_id,share_revision,committed_bytes,committed_files,reconciled_at,dirty) VALUES(?,?,?,?,?,0) ON CONFLICT(share_id) DO UPDATE SET share_revision=excluded.share_revision,committed_bytes=excluded.committed_bytes,committed_files=excluded.committed_files,reconciled_at=excluded.reconciled_at,dirty=0",a.ShareID,a.ShareRevision,info.Bytes,info.Files,now.Unix());e!=nil{return e}
	if _,e=tx.ExecContext(ctx,"INSERT INTO platform_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",quotaKey(a.ShareID),a.StorageID+"/"+info.Identity);e!=nil{return e}
	return tx.Commit()
}

func currentQuota(ctx context.Context,tx *sql.Tx,a FileTransferActor,identity string)(FileQuotaStatus,error){
	q,e:=quotaTx(ctx,tx,a.ShareID)
	if e!=nil{return q,e}
	var stamp string
	if e=tx.QueryRowContext(ctx,"SELECT value FROM platform_settings WHERE key=?",quotaKey(a.ShareID)).Scan(&stamp);e!=nil{return q,e}
	if q.Dirty || q.ShareRevision!=a.ShareRevision || stamp!=a.StorageID+"/"+identity{return q,ErrConflict}
	return q,nil
}

type FileCapacity struct{ SpoolAvailable,StorageAvailable int64 }

func eligibleSpace(cap FileCapacity,pending,added int64)bool{
	// Reserve for both durable spool and anonymous publication inode.
	// Count the full pending amount twice even across distinct devices;
	// this is conservative when current bytes are already allocated.
	if pending<0||added<0||pending>MaxPendingFileBytes||added>MaxPendingFileBytes-pending{return false}
	need:=2*(pending+added)
	return cap.SpoolAvailable>=need&&cap.StorageAvailable>=need
}

func pendingGlobal(ctx context.Context,tx *sql.Tx)(int,int64,error){
	var n int;var bytes int64
	e:=tx.QueryRowContext(ctx,"SELECT count(*),COALESCE(sum(staging_bytes),0) FROM file_transfer_reservations").Scan(&n,&bytes);return n,bytes,e
}
func checkQuotaLimits(ctx context.Context,tx *sql.Tx,a FileTransferActor,q FileQuotaStatus,limits connectivity.FileQuota,bytes,files int64)error{
	if bytes<0||files<0||q.CommittedBytes<0||q.PendingBytes<0||q.CommittedFiles<0||q.PendingFiles<0||
		bytes>limits.MaxBytes-q.CommittedBytes-q.PendingBytes||files>limits.MaxFiles-q.CommittedFiles-q.PendingFiles||
		bytes>limits.MaxPendingBytes-q.PendingBytes{return storage.ErrLimit}
	if limits.MaxClientBytes>0{
		var used,pending int64
		e:=tx.QueryRowContext(ctx,"SELECT COALESCE((SELECT committed_bytes FROM file_client_quota_usage WHERE share_id=? AND client_id=?),0)",a.ShareID,a.ClientID).Scan(&used);if e!=nil{return e}
		e=tx.QueryRowContext(ctx,"SELECT COALESCE(sum(r.reserved_bytes),0) FROM file_transfer_reservations r JOIN file_upload_sessions u ON u.id=r.upload_id WHERE u.share_id=? AND u.client_id=?",a.ShareID,a.ClientID).Scan(&pending);if e!=nil{return e}
		if bytes>limits.MaxClientBytes-used-pending{return storage.ErrLimit}
	}
	return nil
}

func(s *Store) ReserveFileUpload(ctx context.Context,u FileUpload,cap FileCapacity,now time.Time)(FileUpload,error){
	if !validTransferID(u.ID)||!validTransferID(u.StagingID)||u.ExpectedBytes<0||u.ExpectedBytes>MaxPendingFileBytes||
		(len(u.ExpectedSHA256)!=0&&len(u.ExpectedSHA256)!=32)||
		(u.Overwrite&&len(u.DestinationVersion)!=64)||(!u.Overwrite&&u.DestinationVersion!=""){return FileUpload{},ErrDenied}
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return FileUpload{},e};defer tx.Rollback()
	p,e:=checkFileTransferTx(ctx,tx,u.Actor,u.Operation(),now);if e!=nil{return FileUpload{},e}
	if u.ExpectedBytes>p.Settings.MaxFileBytes{return FileUpload{},storage.ErrLimit}
 if u.Actor.Protocol=="sftp"&&u.ExpectedBytes!=0{return FileUpload{},ErrDenied}
	q,e:=currentQuota(ctx,tx,u.Actor,u.StorageIdentity);if e!=nil{return FileUpload{},e}
	files:=int64(1);if u.Overwrite{files=0}
	if e=checkQuotaLimits(ctx,tx,u.Actor,q,p.Share.Definition.Quota,u.ExpectedBytes,files);e!=nil{return FileUpload{},e}
	n,pending,e:=pendingGlobal(ctx,tx);if e!=nil{return FileUpload{},e}
	if n>=MaxPendingFileSessions||!eligibleSpace(cap,pending,u.ExpectedBytes){return FileUpload{},storage.ErrLimit}
	if e=tx.QueryRowContext(ctx,"SELECT count(*) FROM file_transfer_reservations r JOIN file_upload_sessions u ON u.id=r.upload_id WHERE u.flux_id=?",u.Actor.FluxID).Scan(&n);e!=nil{return FileUpload{},e}
	if n>=p.Settings.MaxConcurrentTransfers{return FileUpload{},storage.ErrBusy}
	if len(u.ExpectedSHA256)==0{u.ExpectedSHA256=nil}
	u.State="created";u.ReceivedBytes=0;u.CreatedAt=now.Unix();u.UpdatedAt=u.CreatedAt
	ttl:=p.Settings.MaxDurationSeconds
	if p.Settings.ResumeRetentionSeconds>0 {ttl=p.Settings.ResumeRetentionSeconds}
	u.ExpiresAt=u.CreatedAt+int64(ttl)
	a:=u.Actor
	if _,e=tx.ExecContext(ctx,"INSERT INTO file_upload_sessions("+uploadColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		u.ID,a.FluxID,a.FluxRevision,a.ShareID,a.ShareRevision,a.StorageID,a.StorageRevision,a.ClientID,a.CredentialKind,a.CredentialID,a.Protocol,u.Name,u.StagingID,u.StorageIdentity,u.DestinationVersion,
		u.ExpectedBytes,0,u.ExpectedSHA256,u.Overwrite,u.State,u.CreatedAt,u.UpdatedAt,u.ExpiresAt);e!=nil{return FileUpload{},e}
	if _,e=tx.ExecContext(ctx,"INSERT INTO file_transfer_reservations(upload_id,reserved_bytes,staging_bytes,reserved_files,created_at) VALUES(?,?,?,?,?)",u.ID,u.ExpectedBytes,u.ExpectedBytes,files,u.CreatedAt);e!=nil{return FileUpload{},e}
	return u,tx.Commit()
}

// ExtendSFTPFileUpload reserves the exact next sequential write before any
// bytes reach disk. SFTP v3 OPEN does not carry a reliable final length.
func(s *Store) ExtendSFTPFileUpload(ctx context.Context,id string,a FileTransferActor,offset,added int64,cap FileCapacity,now time.Time)(FileUpload,error){
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return FileUpload{},e};defer tx.Rollback()
	u,p,e:=ownedUpload(ctx,tx,id,a,now);if e!=nil{return u,e}
	if a.Protocol!="sftp"||u.ExpectedBytes!=offset||u.ReceivedBytes!=offset||added<=0||offset<0||added>p.Settings.MaxFileBytes-offset||(u.State!="created"&&u.State!="receiving"){return u,ErrConflict}
	q,e:=currentQuota(ctx,tx,a,u.StorageIdentity);if e!=nil{return u,e}
	if e=checkQuotaLimits(ctx,tx,a,q,p.Share.Definition.Quota,added,0);e!=nil{return u,e}
	_,pending,e:=pendingGlobal(ctx,tx);if e!=nil{return u,e}
	if !eligibleSpace(cap,pending,added){return u,storage.ErrLimit}
	if e=fileUpdateOne(ctx,tx,"UPDATE file_transfer_reservations SET reserved_bytes=reserved_bytes+?,staging_bytes=staging_bytes+? WHERE upload_id=? AND reserved_bytes=? AND staging_bytes=?",added,added,id,offset,offset);e!=nil{return u,e}
	if e=fileUpdateOne(ctx,tx,"UPDATE file_upload_sessions SET expected_bytes=?,updated_at=? WHERE id=? AND expected_bytes=? AND received_bytes=?",offset+added,now.Unix(),id,offset,offset);e!=nil{return u,e}
	u.ExpectedBytes=offset+added;return u,tx.Commit()
}
