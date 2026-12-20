package management

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (h *HumanAuth) AttachSoftwareAcquisition(m *store.AcquisitionManager) { h.softwareAcquisition = m }
func publicAcquisition(j software.Job) software.Job                        { j.Request.Proof = nil; return j }
func (h *HumanAuth) registerSoftwareAcquisition(mux *http.ServeMux, protect protectFunc, root string) {
	mux.HandleFunc("GET "+root, protect(security.SoftwareRead, func(w http.ResponseWriter, r *http.Request) {
		limit, after, ok := page(w, r)
		if !ok {
			return
		}
		rows, e := h.db.ListAcquisitions(r.Context(), after, limit)
		if e != nil {
			h.softwareError(w, r, e, "software.acquisition.list")
			return
		}
		for i := range rows {
			rows[i] = publicAcquisition(rows[i])
		}
		next := ""
		if len(rows) == limit {
			next = rows[len(rows)-1].ID
		}
		writeJSON(w, map[string]any{"items": rows, "next_cursor": next, "acquisition_available": h.softwareAcquisition != nil})
	}))
	mux.HandleFunc("GET "+root+"/{id}", protect(security.SoftwareRead, func(w http.ResponseWriter, r *http.Request) {
		j, e := h.db.AcquisitionJob(r.Context(), r.PathValue("id"))
		if e != nil {
			h.softwareError(w, r, e, "software.acquisition.get")
			return
		}
		writeJSON(w, publicAcquisition(j))
	}))
	mutate := func(fn http.HandlerFunc) http.HandlerFunc {
		return protect(security.SoftwareAcquire, func(w http.ResponseWriter, r *http.Request) {
			if !csrf(w, r) {
				return
			}
			if h.softwareAcquisition == nil {
				writeError(w, r, 503, "software_acquisition_unavailable")
				return
			}
			fn(w, r)
		})
	}
	mux.HandleFunc("POST "+root, mutate(func(w http.ResponseWriter, r *http.Request) {
		var body software.AcquisitionRequest
		if status, code := DecodeJSON(w, r, &body); status != 0 {
			writeError(w, r, status, code)
			return
		}
		j, e := h.softwareAcquisition.Start(r.Context(), actor(r), body)
		if e != nil {
			h.softwareError(w, r, e, "software.acquisition.start")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		writeJSON(w, publicAcquisition(j))
	}))
	mux.HandleFunc("PUT "+root+"/{id}/chunk", mutate(func(w http.ResponseWriter, r *http.Request) {
		offset, e := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
		if e != nil || offset < 0 || !strings.EqualFold(r.Header.Get("Content-Type"), "application/octet-stream") || r.ContentLength <= 0 || r.ContentLength > software.MaxManualChunk {
			writeError(w, r, 400, "invalid_software_chunk")
			return
		}
		j, e := h.softwareAcquisition.Chunk(r.Context(), actor(r), r.PathValue("id"), offset, r.Body)
		if e != nil {
			h.softwareError(w, r, e, "software.acquisition.chunk")
			return
		}
		writeJSON(w, publicAcquisition(j))
	}))
	mux.HandleFunc("POST "+root+"/{id}/cancel", mutate(func(w http.ResponseWriter, r *http.Request) {
		j, e := h.softwareAcquisition.Cancel(r.Context(), actor(r), r.PathValue("id"))
		if e != nil {
			h.softwareError(w, r, e, "software.acquisition.cancel")
			return
		}
		writeJSON(w, publicAcquisition(j))
	}))
}
