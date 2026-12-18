package management

import (
 "context"
 "errors"
 "net/http"
 "time"

 "github.com/fredsm/conflux-service-hub/internal/storage"
 "github.com/fredsm/conflux-service-hub/internal/transfer"
)

func(h *HumanAuth) AttachFileTransfers(m *transfer.Manager){h.transfers=m}
func(h *HumanAuth) fileServicesStatus(w http.ResponseWriter,r *http.Request){
 ctx,cancel:=context.WithTimeout(r.Context(),5*time.Second);defer cancel()
 ledger,e:=h.db.FileServiceLedger(ctx);if e!=nil{h.connectivityError(w,r,e,"file_services.status");return}
 writeJSON(w,map[string]any{"runtime":h.transfers.RuntimeStatus(),"ledger":ledger})
}
func(h *HumanAuth) fileShareStatus(w http.ResponseWriter,r *http.Request){
 ctx,cancel:=context.WithTimeout(r.Context(),5*time.Second);defer cancel()
 out,e:=h.db.FileShareStatus(ctx,r.PathValue("id"));if e!=nil{h.connectivityError(w,r,e,"file_share.status");return}
 writeJSON(w,out)
}
func(h *HumanAuth) fileInventory(w http.ResponseWriter,r *http.Request){
 if !csrf(w,r){return}
 if h.transfers==nil{writeError(w,r,503,"file_services_disabled");return}
 // Unlike the cheap persisted status query, this explicitly requested
 // diagnostic may walk a bounded directory hierarchy.
 ctx,cancel:=context.WithTimeout(r.Context(),15*time.Second);defer cancel()
 out,e:=h.transfers.CheckInventory(ctx,r.PathValue("id"))
 if e!=nil{
  switch{
  case errors.Is(e,storage.ErrBusy):writeError(w,r,429,"inventory_busy")
  case errors.Is(e,storage.ErrDenied):writeError(w,r,403,"inventory_denied")
  case errors.Is(e,storage.ErrLimit):writeError(w,r,409,"inventory_limit")
  case errors.Is(e,storage.ErrConflict):writeError(w,r,409,"inventory_changed")
  case errors.Is(e,storage.ErrUnavailable),errors.Is(e,storage.ErrUnsupported),errors.Is(e,context.DeadlineExceeded):writeError(w,r,503,"inventory_unavailable")
  default:h.connectivityError(w,r,e,"file_share.inventory")
  }
  return
 }
 writeJSON(w,out)
}
