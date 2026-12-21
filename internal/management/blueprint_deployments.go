package management

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (h *HumanAuth) registerBlueprintDeployments(mux *http.ServeMux, protect protectFunc) {
	mux.HandleFunc("POST /management/v1/blueprints/import", protect(security.BlueprintWrite, h.blueprintImport))
	mux.HandleFunc("GET /management/v1/blueprints/{id}/revisions/{revision}/export", protect(security.BlueprintRead, h.blueprintExport))
	mux.HandleFunc("GET /management/v1/blueprint-deployments", protect(security.BlueprintRead, h.blueprintDeploymentList))
	mux.HandleFunc("GET /management/v1/blueprint-deployments/{id}", protect(security.BlueprintRead, h.blueprintDeploymentGet))
	mux.HandleFunc("GET /management/v1/blueprint-deployments/{id}/revisions/{revision}", protect(security.BlueprintRead, h.blueprintDeploymentRevision))
	mux.HandleFunc("POST /management/v1/blueprint-deployments/preview", protect(security.BlueprintWrite, h.blueprintDeploymentPreview))
	mux.HandleFunc("POST /management/v1/blueprint-deployments/{id}/instantiate", protect(security.BlueprintWrite, h.blueprintInstantiate))
	mux.HandleFunc("GET /management/v1/fluxes/{id}/blueprint-owner", protect(security.FluxRead, h.blueprintOwner))
}

func (h *HumanAuth) blueprintImport(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var body struct {
		Definition       blueprint.Definition `json:"definition"`
		ExpectedRevision *uint64              `json:"expected_revision"`
	}
	if status, code := DecodeJSON(w, r, &body); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if body.ExpectedRevision == nil || body.Definition.Validate() != nil {
		writeError(w, r, 400, "invalid_blueprint")
		return
	}
	out, e := h.db.PutBlueprint(r.Context(), actor(r), body.Definition, *body.ExpectedRevision, h.now())
	if e != nil {
		h.blueprintError(w, r, e)
		return
	}
	writeJSON(w, out)
}

func (h *HumanAuth) blueprintExport(w http.ResponseWriter, r *http.Request) {
	rev, e := strconv.ParseUint(r.PathValue("revision"), 10, 63)
	if e != nil || rev == 0 {
		writeError(w, r, 400, "invalid_revision")
		return
	}
	out, e := h.db.BlueprintRevision(r.Context(), r.PathValue("id"), rev)
	if e != nil {
		h.blueprintError(w, r, e)
		return
	}
	writeJSON(w, out.Definition)
}

func (h *HumanAuth) blueprintDeploymentList(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	// Return bounded full plans; default page size is smaller than metadata lists.
	if limit > 20 {
		limit = 20
	}
	rows, e := h.db.ListBlueprintDeployments(r.Context(), after, limit)
	if e != nil {
		h.blueprintError(w, r, e)
		return
	}
	next := ""
	if len(rows) == limit {
		next = rows[len(rows)-1].ID
	}
	writeJSON(w, map[string]any{"items": rows, "next_cursor": next, "deployment_available": h.orchestrator != nil})
}

func (h *HumanAuth) blueprintDeploymentGet(w http.ResponseWriter, r *http.Request) {
	out, e := h.db.BlueprintDeployment(r.Context(), r.PathValue("id"))
	if e != nil {
		h.blueprintError(w, r, e)
		return
	}
	writeJSON(w, out)
}

func (h *HumanAuth) blueprintDeploymentRevision(w http.ResponseWriter, r *http.Request) {
	rev, e := strconv.ParseUint(r.PathValue("revision"), 10, 63)
	if e != nil || rev == 0 {
		writeError(w, r, 400, "invalid_revision")
		return
	}
	out, e := h.db.BlueprintDeploymentRevision(r.Context(), r.PathValue("id"), rev)
	if e != nil {
		h.blueprintError(w, r, e)
		return
	}
	writeJSON(w, out)
}

func (h *HumanAuth) blueprintDeploymentPreview(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var body blueprint.ResolveRequest
	if status, code := DecodeJSON(w, r, &body); status != 0 {
		writeError(w, r, status, code)
		return
	}
	out, e := h.db.PreviewBlueprintDeployment(r.Context(), actor(r), body, h.now())
	if e != nil {
		h.blueprintDeploymentError(w, r, e)
		return
	}
	writeJSON(w, out)
}

func (h *HumanAuth) blueprintInstantiate(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	if h.orchestrator == nil {
		writeError(w, r, 503, "orchestrator_unavailable")
		return
	}
	var body struct {
		Request blueprint.ResolveRequest `json:"request"`
		Token   string                   `json:"token"`
	}
	if status, code := DecodeJSON(w, r, &body); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if body.Request.ID != r.PathValue("id") || body.Request.Validate() != nil || len(body.Token) != 64 {
		writeError(w, r, 400, "invalid_blueprint")
		return
	}
	out, e := h.orchestrator.InstantiateBlueprint(r.Context(), actor(r), body.Request, body.Token, h.now())
	if e != nil {
		if errors.Is(e, orchestrator.ErrActivation) && out.Deployment.Revision != 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			writeJSON(w, out)
			return
		}
		h.blueprintDeploymentError(w, r, e)
		return
	}
	writeJSON(w, out)
}

func (h *HumanAuth) blueprintOwner(w http.ResponseWriter, r *http.Request) {
	out, e := h.db.BlueprintFluxOwner(r.Context(), r.PathValue("id"))
	if e != nil {
		h.blueprintError(w, r, e)
		return
	}
	writeJSON(w, out)
}

func (h *HumanAuth) blueprintDeploymentError(w http.ResponseWriter, r *http.Request, e error) {
	if errors.Is(e, blueprint.ErrInvalid) {
		h.blueprintError(w, r, e)
		return
	}
	h.fluxError(w, r, e, "blueprint.deployment", store.FluxRecord{})
}
