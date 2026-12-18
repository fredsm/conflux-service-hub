package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/storage"
)

func fileUpdateOne(ctx context.Context,tx *sql.Tx,query string,args ...any)error{
	result,e:=tx.ExecContext(ctx,query,args...);if e!=nil{return e};n,e:=result.RowsAffected();if e!=nil{return e};if n!=1{return ErrConflict};return nil
}

// Checkpoint advances only after the caller has durably synced the spool.
func(s *Store) AdvanceFileUpload(ctx context.Context,id string,a FileTransferActor,old,next int64,now time.Time)error{
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
	u,p,e:=ownedUpload(ctx,tx,id,a,now);if e!=nil{return e}
	if u.ReceivedBytes!=old||next<old||next>u.ExpectedBytes||
		(u.State!="created"&&u.State!="receiving"&&u.State!="interrupted"){return ErrConflict}
	if u.State=="interrupted"&&(u.Actor.Protocol!="https"||p.Settings.ResumeRetentionSeconds==0){return ErrDenied}
 if u.Actor.Protocol=="sftp"&&next!=u.ExpectedBytes{return ErrConflict}
	if e=fileUpdateOne(ctx,tx,"UPDATE file_upload_sessions SET received_bytes=?,state='receiving',updated_at=? WHERE id=? AND received_bytes=?",next,now.Unix(),id,old);e!=nil{return e};return tx.Commit()
}

// Interrupt/cancel applies only to sessions that have not begun publication.
// Cancellation is terminal; the reservation remains until spool cleanup.
func(s *Store) StopFileUpload(ctx context.Context,id,state string,now time.Time)error{
	if state!="interrupted"&&state!="canceled"&&state!="expired"&&state!="failed"{return ErrDenied}
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
	u,e:=uploadTx(ctx,tx,id);if e!=nil{return e}
	if terminalUpload(u.State){return nil}
	if u.State=="committing"{return ErrConflict}
	if e=fileUpdateOne(ctx,tx,"UPDATE file_upload_sessions SET state=?,updated_at=? WHERE id=?",state,max(now.Unix(),u.UpdatedAt),id);e!=nil{return e}
	return tx.Commit()
}

func(s *Store) ReleaseFileUpload(ctx context.Context,id string)error{
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
	u,e:=uploadTx(ctx,tx,id);if e!=nil{return e};if !terminalUpload(u.State){return ErrConflict}
	if _,e=tx.ExecContext(ctx,"DELETE FROM file_transfer_reservations WHERE upload_id=?",id);e!=nil{return e};return tx.Commit()
}

func(s *Store) VerifyFileUpload(ctx context.Context,id string,a FileTransferActor,now time.Time)(FileUpload,error){
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return FileUpload{},e};defer tx.Rollback()
	u,_,e:=ownedUpload(ctx,tx,id,a,now);if e!=nil{return FileUpload{},e}
	if u.ReceivedBytes!=u.ExpectedBytes||(u.State!="created"&&u.State!="receiving"&&u.State!="interrupted"){return FileUpload{},ErrConflict}
	if e=fileUpdateOne(ctx,tx,"UPDATE file_upload_sessions SET state='verifying',updated_at=? WHERE id=?",now.Unix(),id);e!=nil{return FileUpload{},e}
	u.State="verifying";return u,tx.Commit()
}

// PrepareFileMutation creates the durable publication barrier before the
// storage engine can perform a filesystem mutation. For uploads it consumes
// an existing reservation. Standalone mutations are metadata-only here;
// copy will use a transfer reservation rather than an untracked data fill.
func(s *Store) PrepareFileMutation(ctx context.Context,id,uploadID string,a FileTransferActor,identity string,r storage.ReservationRequest,cap FileCapacity,now time.Time)error{
	if !validTransferID(id)||!connectivity.FileMutation(r.Operation.Operation)||r.ExpectedBytes<0{return ErrDenied}
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
	p,e:=checkFileTransferTx(ctx,tx,a,r.Operation,now);if e!=nil{return e}
	q,e:=currentQuota(ctx,tx,a,identity);if e!=nil{return e}
	if uploadID!=""{
		u,_,e:=ownedUpload(ctx,tx,uploadID,a,now);if e!=nil{return e}
		if u.State!="verifying"||u.StorageIdentity!=identity||u.ExpectedBytes!=r.ExpectedBytes||u.Operation()!=r.Operation||
			u.DestinationVersion!=r.Existing.Version{return ErrConflict}
		var n int
		if e=tx.QueryRowContext(ctx,"SELECT count(*) FROM file_transfer_reservations WHERE upload_id=? AND reserved_bytes=? AND staging_bytes=?",uploadID,r.ExpectedBytes,r.ExpectedBytes).Scan(&n);e!=nil{return e};if n!=1{return ErrConflict}
		_,pending,e:=pendingGlobal(ctx,tx);if e!=nil{return e};if !eligibleSpace(cap,pending,0){return storage.ErrLimit}
		if e=fileUpdateOne(ctx,tx,"UPDATE file_upload_sessions SET state='committing',updated_at=? WHERE id=? AND state='verifying'",now.Unix(),uploadID);e!=nil{return e}
	}else{
		switch r.Operation.Operation{
		case connectivity.FileMkdir:
			if e=checkQuotaLimits(ctx,tx,a,q,p.Share.Definition.Quota,0,1);e!=nil{return e}
		case connectivity.FileRename,connectivity.FileDelete,connectivity.FileRmdir:
		default:return ErrDenied
		}
	}
	if e=fileUpdateOne(ctx,tx,"UPDATE file_quota_usage SET dirty=1 WHERE share_id=? AND dirty=0",a.ShareID);e!=nil{return e}
	var upload any
	if uploadID!=""{upload=uploadID}
	if _,e=tx.ExecContext(ctx,"INSERT INTO file_mutation_journal(id,upload_id,flux_id,flux_revision,share_id,share_revision,storage_id,storage_revision,client_id,storage_identity,operation,object_path,destination_path,expected_version,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,'prepared',?,?)",
		id,upload,a.FluxID,a.FluxRevision,a.ShareID,a.ShareRevision,a.StorageID,a.StorageRevision,a.ClientID,identity,r.Operation.Operation,r.Operation.Name,r.Operation.Destination,r.Existing.Version,now.Unix(),now.Unix());e!=nil{return e}
	return tx.Commit()
}

// Finalize is called exactly once by the storage reservation callback.
// Never discard an uncertain publication; recovery keeps the quota dirty.
func(s *Store) FinishFileMutation(ctx context.Context,id,uploadID string,a FileTransferActor,r storage.ReservationRequest,out storage.MutationOutcome,now time.Time)error{
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
	var state,share,op,name,dest,version string;var storedUpload sql.NullString
	e=tx.QueryRowContext(ctx,"SELECT state,share_id,operation,object_path,destination_path,expected_version,upload_id FROM file_mutation_journal WHERE id=?",id).Scan(&state,&share,&op,&name,&dest,&version,&storedUpload);if e!=nil{return e}
	if state!="prepared"||share!=a.ShareID||op!=r.Operation.Operation||name!=r.Operation.Name||dest!=r.Operation.Destination||version!=r.Existing.Version||storedUpload.String!=uploadID{return ErrConflict}
	if out.Uncertain{
		if e=fileUpdateOne(ctx,tx,"UPDATE file_mutation_journal SET state='reconcile',published_version=?,updated_at=? WHERE id=?",out.Metadata.Version,now.Unix(),id);e!=nil{return e}
		return tx.Commit()
	}
	journal,session:="aborted","failed"
	if out.Published {
		journal,session="finalized","completed"
		var bytes,files,charge,chargeFiles int64
		switch op{
		case connectivity.FileCreate:bytes,files,charge,chargeFiles=r.ExpectedBytes,1,r.ExpectedBytes,1
		case connectivity.FileOverwrite:bytes,charge=r.ExpectedBytes-r.Existing.Size,r.ExpectedBytes
		case connectivity.FileMkdir:files,chargeFiles=1,1
		case connectivity.FileDelete:bytes,files=-r.Existing.Size,-1
		case connectivity.FileRmdir:files=-1
		case connectivity.FileRename:
		default:return ErrConflict
		}
		if uploadID!=""&&out.Metadata.Size!=r.ExpectedBytes{return ErrConflict}
		if e=fileUpdateOne(ctx,tx,"UPDATE file_quota_usage SET committed_bytes=committed_bytes+?,committed_files=committed_files+?,dirty=0 WHERE share_id=? AND share_revision=? AND dirty=1 AND committed_bytes+?>=0 AND committed_files+?>=0",bytes,files,a.ShareID,a.ShareRevision,bytes,files);e!=nil{return e}
		// Without a durable per-object owner index, client charges are
		// conservative: credit no previous owner's bytes on overwrite/delete.
		if charge!=0||chargeFiles!=0{
			if _,e=tx.ExecContext(ctx,"INSERT INTO file_client_quota_usage(share_id,client_id,committed_bytes,committed_files) VALUES(?,?,?,?) ON CONFLICT(share_id,client_id) DO UPDATE SET committed_bytes=committed_bytes+excluded.committed_bytes,committed_files=committed_files+excluded.committed_files",a.ShareID,a.ClientID,charge,chargeFiles);e!=nil{return e}
		}
	}else{
		if e=fileUpdateOne(ctx,tx,"UPDATE file_quota_usage SET dirty=0 WHERE share_id=? AND share_revision=? AND dirty=1",a.ShareID,a.ShareRevision);e!=nil{return e}
	}
	if e=fileUpdateOne(ctx,tx,"UPDATE file_mutation_journal SET state=?,published_version=?,updated_at=? WHERE id=?",journal,out.Metadata.Version,now.Unix(),id);e!=nil{return e}
	if uploadID!=""{
		if e=fileUpdateOne(ctx,tx,"UPDATE file_upload_sessions SET state=?,updated_at=? WHERE id=? AND state='committing'",session,now.Unix(),uploadID);e!=nil{return e}
	}
	return tx.Commit()
}

// RecoverFileJournal runs only at process startup, after the exclusive spool
// lock has been acquired and before new operations. A prepared operation may
// already have reached the filesystem; keep its reservation and dirty quota.
func(s *Store) RecoverFileJournal(ctx context.Context,now time.Time)error{
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
	if _,e=tx.ExecContext(ctx,"UPDATE file_quota_usage SET dirty=1 WHERE share_id IN (SELECT share_id FROM file_mutation_journal WHERE state IN ('prepared','published','reconcile'))");e!=nil{return e}
	if _,e=tx.ExecContext(ctx,"UPDATE file_mutation_journal SET state='reconcile',updated_at=max(updated_at,?) WHERE state IN ('prepared','published')",now.Unix());e!=nil{return e}
	return tx.Commit()
}

// Prune only terminal sessions whose staging cleanup/reservation release is
// durable. Ambiguous journal and active rows are never removed.
func(s *Store) PruneFileTransfers(ctx context.Context,before time.Time)error{
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
	if _,e=tx.ExecContext(ctx,"DELETE FROM file_mutation_journal WHERE state IN ('finalized','aborted') AND updated_at<? AND (upload_id IS NULL OR upload_id NOT IN (SELECT upload_id FROM file_transfer_reservations))",before.Unix());e!=nil{return e}
	if _,e=tx.ExecContext(ctx,"DELETE FROM file_upload_sessions WHERE state IN ('completed','canceled','expired','failed') AND updated_at<? AND id NOT IN (SELECT upload_id FROM file_transfer_reservations) AND id NOT IN (SELECT upload_id FROM file_mutation_journal WHERE upload_id IS NOT NULL)",before.Unix());e!=nil{return e}
	return tx.Commit()
}
