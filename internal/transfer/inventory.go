package transfer

import (
 "context"
 "errors"

 "github.com/fredsm/conflux-service-hub/internal/storage"
 "github.com/fredsm/conflux-service-hub/internal/store"
)

// InventoryStatus is an explicit operator-requested read-only measurement.
// It does not clear dirty flags, alter reservations or reconcile a journal.
type InventoryStatus struct{
 ShareID string `json:"share_id"`
 ShareRevision int64 `json:"share_revision"`
 Code string `json:"code"`
 Measured bool `json:"measured"`
 ActualBytes int64 `json:"actual_bytes"`
 ActualFiles int64 `json:"actual_files"`
 FreeBytes int64 `json:"free_bytes"`
 LedgerBytes int64 `json:"ledger_bytes"`
 LedgerFiles int64 `json:"ledger_files"`
}
func(m *Manager) CheckInventory(ctx context.Context,id string)(InventoryStatus,error){
 out:=InventoryStatus{ShareID:id}
 if m==nil{return out,storage.ErrUnavailable}
 work,e:=randomID();if e!=nil{return out,e}
 // One inventory globally; also participates in process shutdown.
 if e=m.enter(work,"diagnostic-inventory",1);e!=nil{return out,e};defer m.leave(work)
 before,e:=m.db.FileShareStatus(ctx,id);if e!=nil{return out,e}
 out.ShareRevision=before.ShareRevision
 if !before.Writable{return out,storage.ErrDenied}
 if before.Dirty||before.UnresolvedMutations!=0||before.PendingUploads!=0{out.Code="busy_or_uncertain";return out,nil}
 sh,e:=m.db.Connectivity(ctx,id);if e!=nil{return out,e}
 root,e:=m.db.Connectivity(ctx,before.StorageID);if e!=nil{return out,e}
 if sh.Revision!=before.ShareRevision||root.Revision!=before.StorageRevision||sh.Definition.FileShare==nil||root.Definition.Storage==nil{return out,storage.ErrConflict}
 q,e:=m.db.FileQuota(ctx,id)
 if e!=nil&&!errors.Is(e,store.ErrNotFound){return out,e}
 stampPresent:=e==nil
 info,e:=m.storage.InspectAccounting(ctx,storage.Resource{ID:root.Definition.ID,Revision:root.Revision,Definition:*root.Definition.Storage},storage.ShareResource{ID:id,Revision:sh.Revision,Definition:*sh.Definition.FileShare},true)
 if e!=nil{return out,e}
 after,e:=m.db.FileShareStatus(ctx,id);if e!=nil{return out,e}
 current,e:=m.db.FileQuota(ctx,id);if e!=nil&&!errors.Is(e,store.ErrNotFound){return out,e}
 if before!=after||stampPresent!=(e==nil)||stampPresent&&q!=current{out.Code="changed_during_check";return out,nil}
 out.Measured=true;out.ActualBytes=info.Bytes;out.ActualFiles=info.Files;out.FreeBytes=info.FreeBytes
 out.LedgerBytes=before.CommittedBytes;out.LedgerFiles=before.CommittedFiles
 switch{
 case !before.Initialized:out.Code="uninitialized"
 case before.LedgerRevision!=before.ShareRevision:out.Code="revision_changed"
 case q.Identity!=info.Identity:out.Code="storage_identity_changed"
 case info.Bytes!=before.CommittedBytes||info.Files!=before.CommittedFiles:out.Code="inventory_drift"
 default:out.Code="inventory_matches"
 }
 return out,nil
}
