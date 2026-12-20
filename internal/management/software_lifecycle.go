package management

import (
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"net/http"
)

func redactOperation(o store.SoftwareOperation) store.SoftwareOperation {
	o.Request.Plan.Proof = nil
	if o.Request.Previous != nil {
		p := *o.Request.Previous
		p.Proof = nil
		o.Request.Previous = &p
	}
	return o
}
func (h *HumanAuth) registerSoftwareLifecycle(mux *http.ServeMux, protect protectFunc, root string) {
	h.registerSoftwareAgent(mux, root)
	mux.HandleFunc("GET "+root+"/diagnostics", protect(security.SoftwareRead, func(w http.ResponseWriter, r *http.Request) {
		targets := []software.InstallTarget{}
		catalog := "disabled"
		if h.softwareDeployment {
			var e error
			targets, e = software.CheckDeploymentHost()
			if e != nil {
				catalog = "unavailable"
				targets = nil
			} else {
				catalog = "ready"
			}
		}
		d, e := h.db.SoftwareDiagnostics(r.Context(), targets, h.now())
		if e != nil {
			h.softwareError(w, r, e, "software.diagnostics")
			return
		}
		writeJSON(w, map[string]any{"inventory": d, "repository": h.softwareAcquisition.SoftwareRuntimeStatus(), "target_catalog": catalog, "observations_live": false})
	}))
	read := func(fn http.HandlerFunc) http.HandlerFunc { return protect(security.SoftwareRead, fn) }
	// The transaction checks the precise execute/rollback permission; both
	// built-in permissions currently belong only to administrator.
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
	mux.HandleFunc("GET "+root+"/deployments/{id}/operations", read(func(w http.ResponseWriter, r *http.Request) {
		rows, e := h.db.ListSoftwareOperations(r.Context(), r.PathValue("id"), 100)
		if e != nil {
			h.softwareError(w, r, e, "software.lifecycle.list")
			return
		}
		for i := range rows {
			rows[i] = redactOperation(rows[i])
		}
		writeJSON(w, map[string]any{"items": rows})
	}))
	mux.HandleFunc("GET "+root+"/deployments/{id}/observation", read(func(w http.ResponseWriter, r *http.Request) {
		o, e := h.db.SoftwareObservation(r.Context(), r.PathValue("id"))
		if e != nil {
			h.softwareError(w, r, e, "software.lifecycle.observation")
			return
		}
		writeJSON(w, map[string]any{"observation": o, "live": false})
	}))
	mux.HandleFunc("POST "+root+"/deployments/{id}/operations", mutate(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Kind     string `json:"kind"`
			Revision uint64 `json:"revision"`
		}
		if status, code := DecodeJSON(w, r, &b); status != 0 {
			writeError(w, r, status, code)
			return
		}
		o, e := h.db.BeginSoftwareOperation(r.Context(), actor(r), r.PathValue("id"), b.Kind, b.Revision, h.now())
		if e != nil {
			h.softwareError(w, r, e, "software.lifecycle.begin")
			return
		}
		writeJSON(w, o)
	}))
	mux.HandleFunc("GET "+root+"/operations/{id}", read(func(w http.ResponseWriter, r *http.Request) {
		o, e := h.db.SoftwareOperation(r.Context(), r.PathValue("id"))
		if e != nil {
			h.softwareError(w, r, e, "software.lifecycle.get")
			return
		}
		writeJSON(w, redactOperation(o))
	}))
	mux.HandleFunc("POST "+root+"/operations/{id}/export", mutate(func(w http.ResponseWriter, r *http.Request) {
		req, e := h.db.ExportSoftwareOperation(r.Context(), actor(r), r.PathValue("id"), h.now())
		if e != nil {
			h.softwareError(w, r, e, "software.lifecycle.export")
			return
		}
		writeJSON(w, req)
	}))
	mux.HandleFunc("POST "+root+"/operations/{id}/cancel", mutate(func(w http.ResponseWriter, r *http.Request) {
		o, e := h.db.RequestSoftwareCancellation(r.Context(), actor(r), r.PathValue("id"), h.now())
		if e != nil {
			h.softwareError(w, r, e, "software.lifecycle.cancel")
			return
		}
		writeJSON(w, redactOperation(o))
	}))
	mux.HandleFunc("POST "+root+"/operations/{id}/receipt", mutate(func(w http.ResponseWriter, r *http.Request) {
		var receipt software.LifecycleReceipt
		if status, code := DecodeJSON(w, r, &receipt); status != 0 {
			writeError(w, r, status, code)
			return
		}
		o, e := h.db.ImportSoftwareReceipt(r.Context(), actor(r), r.PathValue("id"), receipt, h.now())
		if e != nil {
			h.softwareError(w, r, e, "software.lifecycle.receipt")
			return
		}
		writeJSON(w, redactOperation(o))
	}))
}
