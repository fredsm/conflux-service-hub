package store

import (
 "context"
 "database/sql"
 "errors"

 "github.com/fredsm/conflux-service-hub/internal/connectivity"
)

// Durable diagnostics expose only aggregate ledger state. IDs of transfers,
// clients, physical identities, paths and journal payloads remain private.
type FileServiceLedgerStatus struct{
 PendingUploads int64 `json:"pending_uploads"`
 PendingBytes int64 `json:"pending_bytes"`
 PendingFiles int64 `json:"pending_files"`
 DirtyShares int64 `json:"dirty_shares"`
 UnresolvedMutations int64 `json:"unresolved_mutations"`
 ReconciliationRequired int64 `json:"reconciliation_required"`
}

func(s *Store) FileServiceLedger(ctx context.Context)(FileServiceLedgerStatus,error){
 var out FileServiceLedgerStatus
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return out,e};defer tx.Rollback()
 if e=tx.QueryRowContext(ctx,"SELECT count(*),COALESCE(sum(reserved_bytes),0),COALESCE(sum(reserved_files),0) FROM file_transfer_reservations").Scan(&out.PendingUploads,&out.PendingBytes,&out.PendingFiles);e!=nil{return out,e}
 if e=tx.QueryRowContext(ctx,"SELECT count(*) FROM file_quota_usage WHERE dirty=1").Scan(&out.DirtyShares);e!=nil{return out,e}
 if e=tx.QueryRowContext(ctx,"SELECT count(*),COALESCE(sum(CASE WHEN state='reconcile' THEN 1 ELSE 0 END),0) FROM file_mutation_journal WHERE state IN ('prepared','published','reconcile')").Scan(&out.UnresolvedMutations,&out.ReconciliationRequired);e!=nil{return out,e}
 return out,tx.Commit()
}

type FileShareStatus struct{
 ShareID string `json:"share_id"`
 ShareRevision int64 `json:"share_revision"`
 StorageID string `json:"storage_id"`
 StorageRevision int64 `json:"storage_revision"`
 Writable bool `json:"writable"`
 Limits connectivity.FileQuota `json:"limits"`
 Initialized bool `json:"initialized"`
 LedgerRevision int64 `json:"ledger_revision"`
 CommittedBytes int64 `json:"committed_bytes"`
 CommittedFiles int64 `json:"committed_files"`
 PendingBytes int64 `json:"pending_bytes"`
 PendingFiles int64 `json:"pending_files"`
 PendingUploads int64 `json:"pending_uploads"`
 Dirty bool `json:"dirty"`
 UnresolvedMutations int64 `json:"unresolved_mutations"`
 ReconciliationRequired int64 `json:"reconciliation_required"`
 ReconciledAt int64 `json:"reconciled_at,omitempty"`
 Code string `json:"code"`
}

func(s *Store) FileShareStatus(ctx context.Context,id string)(FileShareStatus,error){
 var out FileShareStatus
 if !connectivity.ValidID(id){return out,connectivity.ErrInvalid}
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return out,e};defer tx.Rollback()
 rec,e:=getConnectivity(ctx,tx,id);if e!=nil{return out,e}
 sh:=rec.Definition.FileShare;if sh==nil{return out,connectivity.ErrInvalid}
 root,e:=getConnectivity(ctx,tx,sh.StorageID);if e!=nil{return out,e}
 if root.Definition.Storage==nil{return out,connectivity.ErrReference}
 out=FileShareStatus{ShareID:id,ShareRevision:rec.Revision,StorageID:sh.StorageID,StorageRevision:root.Revision,Writable:sh.Writable,Limits:sh.Quota,Code:"uninitialized"}
 e=tx.QueryRowContext(ctx,"SELECT share_revision,committed_bytes,committed_files,dirty,reconciled_at FROM file_quota_usage WHERE share_id=?",id).Scan(&out.LedgerRevision,&out.CommittedBytes,&out.CommittedFiles,&out.Dirty,&out.ReconciledAt)
 if e==nil{out.Initialized=true;out.Code="ready"}else if !errors.Is(e,sql.ErrNoRows){return out,e}
 if e=tx.QueryRowContext(ctx,"SELECT count(*),COALESCE(sum(r.reserved_bytes),0),COALESCE(sum(r.reserved_files),0) FROM file_transfer_reservations r JOIN file_upload_sessions u ON u.id=r.upload_id WHERE u.share_id=?",id).Scan(&out.PendingUploads,&out.PendingBytes,&out.PendingFiles);e!=nil{return out,e}
 if e=tx.QueryRowContext(ctx,"SELECT count(*),COALESCE(sum(CASE WHEN state='reconcile' THEN 1 ELSE 0 END),0) FROM file_mutation_journal WHERE share_id=? AND state IN ('prepared','published','reconcile')",id).Scan(&out.UnresolvedMutations,&out.ReconciliationRequired);e!=nil{return out,e}
 switch{
 case out.ReconciliationRequired>0:out.Code="reconciliation_required"
 case out.Dirty||out.UnresolvedMutations>0:out.Code="publication_pending_or_uncertain"
 case out.Initialized&&out.LedgerRevision!=out.ShareRevision:out.Code="revision_changed"
 case !out.Writable:out.Code="read_only"
 case out.Initialized&&(out.CommittedBytes>out.Limits.MaxBytes||out.CommittedFiles>out.Limits.MaxFiles||
  out.PendingBytes>out.Limits.MaxPendingBytes||out.PendingBytes>out.Limits.MaxBytes-out.CommittedBytes||out.PendingFiles>out.Limits.MaxFiles-out.CommittedFiles):out.Code="quota_exceeded"
 }
 return out,tx.Commit()
}
