package management

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

func (h *HumanAuth) registerConnectivity(mux *http.ServeMux, protect protectFunc) {
	mux.HandleFunc("GET /management/v1/connectivity", protect(security.ConnectivityRead, h.connectivityList))
	mux.HandleFunc("GET /management/v1/connectivity/{id}", protect(security.ConnectivityRead, h.connectivityGet))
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
	writeJSON(w,map[string]any{"items":items, "next_cursor":next, "mode":"configuration_only"})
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
	put := h.db.PutConnectivity
	if h.vault != nil { put = h.vault.PutConnectivity }
	rec, err := put(r.Context(),actor(r),body.Definition,*body.ExpectedRevision,h.now())
	if err != nil { h.connectivityError(w,r,err,"connectivity.put"); return }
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
	w.WriteHeader(http.StatusNoContent)
}

func(h *HumanAuth) connectivityTLSStatus(w http.ResponseWriter,r *http.Request){
	if h.vault==nil{writeError(w,r,http.StatusServiceUnavailable,"vault_unavailable");return}
	status,err:=h.vault.ConnectivityTLSStatus(r.Context(),r.PathValue("id"),h.now())
	if err!=nil{h.connectivityError(w,r,err,"connectivity.tls.status");return}
	writeJSON(w,status)
}
