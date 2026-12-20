package management

import (
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"net/http"
	"strconv"
)

func (h *HumanAuth) EnableSoftwareDeployment() { h.softwareDeployment = true }
func (h *HumanAuth) registerSoftwareDeployment(mux *http.ServeMux, protect protectFunc, root string) {
	h.registerSoftwareLifecycle(mux, protect, root)
	read := func(fn http.HandlerFunc) http.HandlerFunc { return protect(security.SoftwareRead, fn) }
	mutate := func(fn http.HandlerFunc) http.HandlerFunc {
		return protect(security.SoftwareDeploy, func(w http.ResponseWriter, r *http.Request) {
			if !csrf(w, r) {
				return
			}
			if !h.softwareDeployment || h.softwareAcquisition == nil {
				writeError(w, r, 503, "software_deployment_unavailable")
				return
			}
			fn(w, r)
		})
	}
	mux.HandleFunc("GET "+root+"/targets", read(func(w http.ResponseWriter, r *http.Request) {
		targets := []software.InstallTarget{}
		if h.softwareDeployment {
			var e error
			targets, e = software.CheckDeploymentHost()
			if e != nil {
				h.softwareError(w, r, e, "software.targets.list")
				return
			}
		}
		writeJSON(w, map[string]any{"items": targets, "planning_available": h.softwareDeployment, "execution_available": false})
	}))
	mux.HandleFunc("GET "+root+"/deployments", read(func(w http.ResponseWriter, r *http.Request) {
		limit, after, ok := page(w, r)
		if !ok {
			return
		}
		rows, e := h.db.ListSoftwareDeployments(r.Context(), after, limit)
		if e != nil {
			h.softwareError(w, r, e, "software.deployment.list")
			return
		}
		for i := range rows {
			rows[i].Proof = nil
		}
		next := ""
		if len(rows) == limit {
			next = rows[len(rows)-1].DeploymentID
		}
		writeJSON(w, map[string]any{"items": rows, "next_cursor": next, "execution_available": false})
	}))
	get := func(w http.ResponseWriter, r *http.Request) {
		var rev uint64
		if v := r.PathValue("revision"); v != "" {
			var e error
			rev, e = strconv.ParseUint(v, 10, 63)
			if e != nil || rev == 0 {
				writeError(w, r, 400, "invalid_revision")
				return
			}
		}
		p, e := h.db.SoftwareDeployment(r.Context(), r.PathValue("id"), rev)
		if e != nil {
			h.softwareError(w, r, e, "software.deployment.get")
			return
		}
		p.Proof = nil
		writeJSON(w, p)
	}
	mux.HandleFunc("GET "+root+"/deployments/{id}", read(get))
	mux.HandleFunc("GET "+root+"/deployments/{id}/revisions/{revision}", read(get))
	mux.HandleFunc("PUT "+root+"/deployments/{id}", mutate(func(w http.ResponseWriter, r *http.Request) {
		var b store.DeploymentChange
		if status, code := DecodeJSON(w, r, &b); status != 0 {
			writeError(w, r, status, code)
			return
		}
		p, e := h.db.PutSoftwareDeployment(r.Context(), actor(r), r.PathValue("id"), b, h.now())
		if e != nil {
			h.softwareError(w, r, e, "software.deployment.put")
			return
		}
		writeJSON(w, p)
	}))
	mux.HandleFunc("POST "+root+"/deployments/{id}/export", mutate(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Revision uint64 `json:"revision"`
		}
		if status, code := DecodeJSON(w, r, &b); status != 0 {
			writeError(w, r, status, code)
			return
		}
		if b.Revision == 0 {
			writeError(w, r, 400, "invalid_revision")
			return
		}
		p, e := h.db.ExportInstallPlan(r.Context(), actor(r), r.PathValue("id"), b.Revision, h.now())
		if e != nil {
			h.softwareError(w, r, e, "software.deployment.export")
			return
		}
		writeJSON(w, p)
	}))
}
