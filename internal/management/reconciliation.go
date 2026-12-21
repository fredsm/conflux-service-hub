package management

import (
	"errors"
	"net/http"

	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (h *HumanAuth) registerReconciliation(mux *http.ServeMux, protect protectFunc) {
	mux.HandleFunc("GET /management/v1/blueprint-deployments/{id}/reconciliation", protect(security.BlueprintRead, h.reconciliationStatus))
	mux.HandleFunc("POST /management/v1/blueprint-deployments/{id}/reconciliation/preview", protect(security.BlueprintWrite, h.reconciliationPreview))
	mux.HandleFunc("POST /management/v1/blueprint-deployments/{id}/reconciliation/apply", protect(security.BlueprintWrite, h.reconciliationApply))
	mux.HandleFunc("POST /management/v1/blueprint-deployments/{id}/reconciliation/recover", protect(security.BlueprintWrite, h.reconciliationRecover))
}
func (h *HumanAuth) reconciliationStatus(w http.ResponseWriter, r *http.Request) {
	if h.orchestrator == nil {
		out, e := h.db.ReconciliationStatus(r.Context(), r.PathValue("id"), h.now())
		if e != nil {
			h.blueprintDeploymentError(w, r, e)
			return
		}
		writeJSON(w, out)
		return
	}
	out, e := h.orchestrator.BlueprintReconciliationStatus(r.Context(), r.PathValue("id"), h.now())
	if e != nil {
		h.blueprintDeploymentError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) reconciliationPreview(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var body store.ReconcileRequest
	if status, code := DecodeJSON(w, r, &body); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if body.ID != r.PathValue("id") {
		writeError(w, r, 400, "invalid_blueprint")
		return
	}
	out, e := h.db.PreviewReconciliation(r.Context(), actor(r), body, h.now())
	if e != nil {
		h.blueprintDeploymentError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) reconciliationApply(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	if h.orchestrator == nil {
		writeError(w, r, 503, "orchestrator_unavailable")
		return
	}
	var body struct {
		Request store.ReconcileRequest `json:"request"`
		Token   string                 `json:"token"`
	}
	if status, code := DecodeJSON(w, r, &body); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if body.Request.ID != r.PathValue("id") {
		writeError(w, r, 400, "invalid_blueprint")
		return
	}
	out, e := h.orchestrator.ReconcileBlueprint(r.Context(), actor(r), body.Request, body.Token, h.now())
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
func (h *HumanAuth) reconciliationRecover(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	if h.orchestrator == nil {
		writeError(w, r, 503, "orchestrator_unavailable")
		return
	}
	var body struct {
		FluxID             string `json:"flux_id"`
		DeploymentRevision uint64 `json:"deployment_revision"`
		FluxRevision       uint64 `json:"flux_revision"`
	}
	if status, code := DecodeJSON(w, r, &body); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if body.FluxID == "" || len(body.FluxID) > 63 {
		writeError(w, r, 400, "invalid_blueprint")
		return
	}
	out, e := h.orchestrator.RecoverBlueprintFlux(r.Context(), actor(r), r.PathValue("id"), body.FluxID, body.DeploymentRevision, body.FluxRevision, h.now())
	if e != nil {
		if errors.Is(e, orchestrator.ErrActivation) && out.FluxID != "" {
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
