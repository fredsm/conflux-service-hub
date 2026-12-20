package management

import (
	"errors"
 "context"
 "time"
 "github.com/fredsm/conflux-service-hub/internal/storage"
	"net/http"
	"strconv"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/dataplane"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (h *HumanAuth) AttachServicePlane(m *dataplane.Manager){h.plane=m}

func (h *HumanAuth) registerConnectivity(mux *http.ServeMux, protect protectFunc) {
	mux.HandleFunc("GET /management/v1/file-services/status",protect(security.ConnectivityRead,h.fileServicesStatus))
 mux.HandleFunc("GET /management/v1/connectivity/{id}/file-status",protect(security.ConnectivityRead,h.fileShareStatus))
 mux.HandleFunc("POST /management/v1/connectivity/{id}/file-inventory",protect(security.ConnectivityRead,h.fileInventory))
 mux.HandleFunc("GET /management/v1/connectivity-diagnostics",protect(security.ConnectivityRead,h.connectivityDiagnostics))
	mux.HandleFunc("POST /management/v1/connectivity-route-preview",protect(security.ConnectivityRead,h.connectivityRoutePreview))
	mux.HandleFunc("GET /management/v1/connectivity/{id}/storage-status",protect(security.ConnectivityRead,h.connectivityStorageStatus))
 mux.HandleFunc("GET /management/v1/connectivity/{id}/transport-status",protect(security.ConnectivityRead,h.connectivityTransportStatus))
	mux.HandleFunc("GET /management/v1/connectivity", protect(security.ConnectivityRead, h.connectivityList))
	mux.HandleFunc("GET /management/v1/connectivity/{id}", protect(security.ConnectivityRead, h.connectivityGet))
	mux.HandleFunc("GET /management/v1/connectivity/{id}/runtime-status", protect(security.ConnectivityRead,h.connectivityRuntimeStatus))
	mux.HandleFunc("GET /management/v1/connectivity/{id}/tls-status", protect(security.ConnectivityRead,h.connectivityTLSStatus))
	mux.HandleFunc("PUT /management/v1/connectivity/{id}", protect(security.ConnectivityWrite, h.connectivityPut))
	mux.HandleFunc("DELETE /management/v1/connectivity/{id}", protect(security.ConnectivityWrite, h.connectivityDelete))
}

func (h *HumanAuth) connectivityError(w http.ResponseWriter, r *http.Request, err error, action string) {
	switch {
	case errors.Is(err, connectivity.ErrInvalid):
		writeError(w,r,http.StatusBadRequest,"invalid_connectivity_definition")
	case errors.Is(err, connectivity.ErrConflict):
		writeError(w,r,http.StatusConflict,"connectivity_conflict")
	case errors.Is(err, connectivity.ErrTLSMaterial):
		writeError(w,r,http.StatusBadRequest,"invalid_tls_material")
	case errors.Is(err, connectivity.ErrReference):
		writeError(w,r,http.StatusBadRequest,"invalid_connectivity_reference")
	default:
		h.storeError(w,r,err,action,actor(r).UserID)
	}
}

func (h *HumanAuth) connectivityList(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w,r)
	if !ok { return }
	items, err := h.db.ListConnectivity(r.Context(),after,limit)
	if err != nil { h.connectivityError(w,r,err,"connectivity.list"); return }
	next := ""
	if len(items) == limit { next = items[len(items)-1].Definition.ID }
	mode:="configuration_only";if h.plane!=nil{mode="managed_service_listeners"}
	writeJSON(w,map[string]any{"items":items, "next_cursor":next, "mode":mode, "network_execution_available":h.vault!=nil&&(h.vault.TCPExecutionAvailable()||h.vault.UDPExecutionAvailable()||h.vault.ForwardExecutionAvailable()), "tcp_execution_available":h.vault!=nil&&h.vault.TCPExecutionAvailable(), "udp_execution_available":h.vault!=nil&&h.vault.UDPExecutionAvailable(), "forward_execution_available":h.vault!=nil&&h.vault.ForwardExecutionAvailable()})
}

func (h *HumanAuth) connectivityGet(w http.ResponseWriter, r *http.Request) {
	rec, err := h.db.Connectivity(r.Context(),r.PathValue("id"))
	if err != nil { h.connectivityError(w,r,err,"connectivity.read"); return }
	writeJSON(w,rec)
}

func (h *HumanAuth) connectivityPut(w http.ResponseWriter, r *http.Request) {
	if !csrf(w,r) { return }
	var body struct {
		Definition connectivity.Definition `json:"definition"`
		ExpectedRevision *int64 `json:"expected_revision"`
	}
	if status, code := DecodeJSON(w,r,&body); status != 0 { writeError(w,r,status,code); return }
	if body.ExpectedRevision == nil || body.Definition.ID != r.PathValue("id") {
		writeError(w,r,400,"invalid_connectivity_definition")
		return
	}
	if h.plane!=nil&&body.Definition.Listener!=nil&&(body.Definition.Listener.Enabled||connectivity.IsNetworkProtocol(body.Definition.Listener.Protocol))&&h.plane.Reserved(*body.Definition.Listener){writeError(w,r,409,"protected_address");return}
	put := h.db.PutConnectivity
	if h.vault != nil { put = h.vault.PutConnectivity }
	rec, err := put(r.Context(),actor(r),body.Definition,*body.ExpectedRevision,h.now())
	if err != nil { h.connectivityError(w,r,err,"connectivity.put"); return }
	if h.plane!=nil{h.plane.Notify()}
	writeJSON(w,rec)
}

func (h *HumanAuth) connectivityDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf(w,r) { return }
	revision, err := strconv.ParseInt(r.URL.Query().Get("expected_revision"),10,64)
	if err != nil || revision < 1 { writeError(w,r,400,"invalid_revision"); return }
	if err := h.db.DeleteConnectivity(r.Context(),actor(r),r.PathValue("id"),revision,h.now()); err != nil {
		h.connectivityError(w,r,err,"connectivity.delete")
		return
	}
	if h.plane!=nil{h.plane.Notify()}
	w.WriteHeader(http.StatusNoContent)
}

func(h *HumanAuth) connectivityTLSStatus(w http.ResponseWriter,r *http.Request){
	if h.vault==nil{writeError(w,r,http.StatusServiceUnavailable,"vault_unavailable");return}
	status,err:=h.vault.ConnectivityTLSStatus(r.Context(),r.PathValue("id"),h.now())
	if err!=nil{h.connectivityError(w,r,err,"connectivity.tls.status");return}
	writeJSON(w,status)
}


func(h *HumanAuth) connectivityRuntimeStatus(w http.ResponseWriter,r *http.Request){
	rec,err:=h.db.Connectivity(r.Context(),r.PathValue("id"))
	if err!=nil{h.connectivityError(w,r,err,"connectivity.runtime.status");return}
	l:=rec.Definition.Listener
	if l==nil{writeError(w,r,400,"not_a_listener");return}
	if h.plane==nil{writeError(w,r,503,"service_plane_unavailable");return}
	st,ok:=h.plane.Status(rec.Definition.ID)
	if !ok||st.DesiredRevision!=rec.Revision{
		observed:=st.ObservedRevision
		st=dataplane.Status{ID:rec.Definition.ID,Address:l.Address,Protocol:l.Protocol,DesiredEnabled:l.Enabled,DesiredRevision:rec.Revision,ObservedRevision:observed,State:"pending",Code:"reconcile_pending"}
	}
	writeJSON(w,st)
}


func(h *HumanAuth) connectivityDiagnostics(w http.ResponseWriter,r *http.Request){
	if h.plane==nil{writeError(w,r,503,"service_plane_unavailable");return}
	writeJSON(w,h.plane.Diagnostics())
}

func(h *HumanAuth) connectivityTransportStatus(w http.ResponseWriter,r *http.Request){
	if h.plane==nil{writeError(w,r,503,"service_plane_unavailable");return}
	status,err:=h.plane.UpstreamStatus(r.Context(),r.PathValue("id"),h.now())
	if err!=nil{h.connectivityError(w,r,err,"connectivity.transport.status");return}
	writeJSON(w,status)
}

func(h *HumanAuth) connectivityRoutePreview(w http.ResponseWriter,r *http.Request){
	if !csrf(w,r){return}
	var in store.RoutePreviewRequest
	if status,code:=DecodeJSON(w,r,&in);status!=0{writeError(w,r,status,code);return}
	out,err:=h.db.PreviewRoute(r.Context(),in)
	if err!=nil{h.connectivityError(w,r,err,"connectivity.route.preview");return}
	writeJSON(w,out)
}

func(h *HumanAuth) AttachStorageCheck(check func(context.Context,string)(storage.Status,error)){h.storageCheck=check}
func(h *HumanAuth) connectivityStorageStatus(w http.ResponseWriter,r *http.Request){
 if h.storageCheck==nil{writeError(w,r,503,"storage_unavailable");return}
 ctx,cancel:=context.WithTimeout(r.Context(),5*time.Second);defer cancel()
 status,err:=h.storageCheck(ctx,r.PathValue("id"))
 if err!=nil{h.connectivityError(w,r,err,"connectivity.storage.status");return}
 writeJSON(w,status)
}
