package management

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (h *HumanAuth) registerBlueprints(mux *http.ServeMux, protect protectFunc) {
 h.registerGit(mux,protect)
 h.registerBlueprintDeployments(mux,protect)
 h.registerReconciliation(mux,protect)
 h.registerTopology(mux,protect)
	mux.HandleFunc("GET /management/v1/blueprints", protect(security.BlueprintRead, h.blueprintList))
	mux.HandleFunc("GET /management/v1/blueprints/{id}", protect(security.BlueprintRead, h.blueprintGet))
	mux.HandleFunc("GET /management/v1/blueprints/{id}/revisions", protect(security.BlueprintRead, h.blueprintHistory))
	mux.HandleFunc("GET /management/v1/blueprints/{id}/revisions/{revision}", protect(security.BlueprintRead, h.blueprintRevision))
	mux.HandleFunc("PUT /management/v1/blueprints/{id}", protect(security.BlueprintWrite, h.blueprintPut))
	mux.HandleFunc("POST /management/v1/blueprints/validate", protect(security.BlueprintWrite, h.blueprintValidate))
}

func (h *HumanAuth) blueprintError(w http.ResponseWriter, r *http.Request, e error) {
	switch {
	case errors.Is(e, blueprint.ErrInvalid):
		writeError(w, r, 400, "invalid_blueprint")
	case errors.Is(e, store.ErrConflict):
		writeError(w, r, 409, "revision_conflict")
	default:
		h.storeError(w, r, e, "blueprint", actor(r).UserID)
	}
}

func (h *HumanAuth) blueprintList(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	rows, e := h.db.ListBlueprints(r.Context(), after, limit)
	if e != nil {
		h.blueprintError(w, r, e)
		return
	}
	next := ""
	if len(rows) == limit {
		next = rows[len(rows)-1].Definition.ID
	}
	writeJSON(w, map[string]any{"items": rows, "next_cursor": next, "deployment_available": h.orchestrator != nil})
}
func (h *HumanAuth) blueprintGet(w http.ResponseWriter, r *http.Request) {
	out, e := h.db.Blueprint(r.Context(), r.PathValue("id"))
	if e != nil {
		h.blueprintError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) blueprintRevision(w http.ResponseWriter, r *http.Request) {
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
	writeJSON(w, out)
}
func (h *HumanAuth) blueprintHistory(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	var cursor uint64
	if after != "" {
		v, e := strconv.ParseUint(after, 10, 63)
		if e != nil || v > blueprint.MaxRevisions {
			writeError(w, r, 400, "invalid_revision")
			return
		}
		cursor = v
	}
	if _, e := h.db.Blueprint(r.Context(), r.PathValue("id")); e != nil {
		h.blueprintError(w, r, e)
		return
	}
	rows, e := h.db.BlueprintHistory(r.Context(), r.PathValue("id"), cursor, limit)
	if e != nil {
		h.blueprintError(w, r, e)
		return
	}
	next := ""
	if len(rows) == limit {
		next = strconv.FormatUint(rows[len(rows)-1].Revision, 10)
	}
	writeJSON(w, map[string]any{"items": rows, "next_cursor": next})
}
func (h *HumanAuth) blueprintPut(w http.ResponseWriter, r *http.Request) {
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
	if body.ExpectedRevision == nil || body.Definition.ID != r.PathValue("id") || body.Definition.Validate() != nil {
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
func (h *HumanAuth) blueprintValidate(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	if e := h.db.CheckBlueprintActor(r.Context(), actor(r), h.now()); e != nil {
		h.blueprintError(w, r, e)
		return
	}
	var d blueprint.Definition
	if status, code := DecodeJSON(w, r, &d); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if d.Validate() != nil {
		writeError(w, r, 400, "invalid_blueprint")
		return
	}
	writeJSON(w, map[string]any{"valid": true, "deployment_available": false})
}
