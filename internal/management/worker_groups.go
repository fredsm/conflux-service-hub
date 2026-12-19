package management

import (
	"net/http"
	"strconv"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (h *HumanAuth) registerWorkerGroups(mux *http.ServeMux, protect protectFunc) {
	mux.HandleFunc("GET /management/v1/worker-diagnostics", protect(security.FluxRead, h.workerDiagnostics))
	mux.HandleFunc("GET /management/v1/worker-groups", protect(security.FluxRead, h.workerGroupList))
	mux.HandleFunc("GET /management/v1/worker-groups/{id}", protect(security.FluxRead, h.workerGroupGet))
	mux.HandleFunc("GET /management/v1/worker-groups/{id}/revisions/{revision}", protect(security.FluxRead, h.workerGroupRevision))
	mux.HandleFunc("PUT /management/v1/worker-groups/{id}", protect(security.SystemWrite, h.workerGroupPut))
}
func (h *HumanAuth) workerGroupList(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	rows, e := h.db.ListWorkerGroups(r.Context(), after, limit)
	if e != nil {
		h.fluxError(w, r, e, "worker_group.list", store.FluxRecord{})
		return
	}
	next := ""
	if len(rows) == limit {
		next = rows[len(rows)-1].Definition.ID
	}
	writeJSON(w, map[string]any{"items": rows, "next_cursor": next, "execution_available": h.orchestrator != nil && h.orchestrator.WorkerExecutionAvailable()})
}
func (h *HumanAuth) workerGroupGet(w http.ResponseWriter, r *http.Request) {
	out, e := h.db.WorkerGroup(r.Context(), r.PathValue("id"))
	if e != nil {
		h.fluxError(w, r, e, "worker_group.get", store.FluxRecord{})
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) workerGroupRevision(w http.ResponseWriter, r *http.Request) {
	rev, e := strconv.ParseUint(r.PathValue("revision"), 10, 63)
	if e != nil || rev == 0 {
		writeError(w, r, 400, "invalid_revision")
		return
	}
	out, e := h.db.WorkerGroupRevision(r.Context(), r.PathValue("id"), rev)
	if e != nil {
		h.fluxError(w, r, e, "worker_group.history", store.FluxRecord{})
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) workerGroupPut(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var body struct {
		Definition       flux.WorkerGroup `json:"definition"`
		ExpectedRevision *uint64          `json:"expected_revision"`
	}
	if status, code := DecodeJSON(w, r, &body); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if body.ExpectedRevision == nil || body.Definition.ID != r.PathValue("id") || body.Definition.Validate() != nil {
		writeError(w, r, 400, "invalid_worker_group")
		return
	}
	out, e := h.db.PutWorkerGroup(r.Context(), actor(r), body.Definition, *body.ExpectedRevision, h.now())
	if e != nil {
		h.fluxError(w, r, e, "worker_group.put", store.FluxRecord{})
		return
	}
	writeJSON(w, out)
}

func (h *HumanAuth) workerDiagnostics(w http.ResponseWriter, r *http.Request) {
	if h.orchestrator == nil {
		writeError(w, r, 503, "orchestrator_unavailable")
		return
	}
	writeJSON(w, h.orchestrator.WorkerStatus())
}
