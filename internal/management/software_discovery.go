package management

import (
	"net/http"
	"strconv"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
)

func (h *HumanAuth) registerSoftwareDiscovery(mux *http.ServeMux, protect protectFunc, root string) {
	mux.HandleFunc("POST "+root+"/discover", protect(security.SoftwareRegistryWrite, func(w http.ResponseWriter, r *http.Request) {
		if !csrf(w, r) {
			return
		}
		var b struct {
			ExpectedRevision uint64 `json:"expected_revision"`
		}
		if status, code := DecodeJSON(w, r, &b); status != 0 {
			writeError(w, r, status, code)
			return
		}
		if b.ExpectedRevision == 0 {
			writeError(w, r, 400, "invalid_revision")
			return
		}
		out, e := h.db.DiscoverSoftware(r.Context(), h.vault, actor(r), r.PathValue("id"), b.ExpectedRevision, h.now)
		if e != nil {
			h.softwareError(w, r, e, "software.discovery")
			return
		}
		writeJSON(w, out)
	}))
	mux.HandleFunc("POST "+root+"/releases", protect(security.SoftwareRegistryWrite, func(w http.ResponseWriter, r *http.Request) {
		if !csrf(w, r) {
			return
		}
		var b struct {
			ExpectedRevision uint64             `json:"expected_revision"`
			Release          software.Candidate `json:"release"`
		}
		if status, code := DecodeJSON(w, r, &b); status != 0 {
			writeError(w, r, status, code)
			return
		}
		if b.ExpectedRevision == 0 {
			writeError(w, r, 400, "invalid_revision")
			return
		}
		out, e := h.db.RegisterSoftwareRelease(r.Context(), actor(r), r.PathValue("id"), b.ExpectedRevision, b.Release, h.now())
		if e != nil {
			h.softwareError(w, r, e, "software.release.register")
			return
		}
		writeJSON(w, out)
	}))
	mux.HandleFunc("GET "+root+"/releases", protect(security.SoftwareRead, func(w http.ResponseWriter, r *http.Request) {
		limit, after, ok := page(w, r)
		if !ok {
			return
		}
		if r.URL.Query().Get("limit") == "" {
			limit = 20
		}
		if limit > 20 {
			writeError(w, r, 400, "invalid_limit")
			return
		}
		var rev uint64
		if raw := r.URL.Query().Get("revision"); raw != "" {
			var e error
			rev, e = strconv.ParseUint(raw, 10, 63)
			if e != nil || rev == 0 {
				writeError(w, r, 400, "invalid_revision")
				return
			}
		}
		rows, e := h.db.ListSoftwareReleases(r.Context(), r.PathValue("id"), rev, after, limit)
		if e != nil {
			h.softwareError(w, r, e, "software.releases")
			return
		}
		next := ""
		if len(rows) == limit {
			next = rows[len(rows)-1].Release.ID
		}
		writeJSON(w, map[string]any{"items": rows, "next_cursor": next, "acquisition_available": false})
	}))
}
