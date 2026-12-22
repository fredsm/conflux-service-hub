package management

import (
	"net/http"
	"strconv"

	"github.com/fredsm/conflux-service-hub/internal/remoteagent"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (h *HumanAuth) registerRemoteWork(mux *http.ServeMux, protect protectFunc) {
	mux.HandleFunc("GET /management/v1/topology/assignments", protect(security.TopologyRead, h.remoteAssignments))
	mux.HandleFunc("GET /management/v1/topology/assignments/{id}/revisions/{revision}", protect(security.TopologyRead, h.remoteAssignmentRevision))
	mux.HandleFunc("PUT /management/v1/topology/assignments/{id}", protect(security.RemoteAgentWrite, h.remoteAssignmentPut))
	mux.HandleFunc("POST /management/v1/topology/assignments/{id}/operations", protect(security.RemoteAgentWrite, h.remoteOperationQueue))
	mux.HandleFunc("GET /management/v1/topology/operations/{id}", protect(security.TopologyRead, h.remoteOperationGet))
}
func (h *HumanAuth) remoteAssignments(w http.ResponseWriter, r *http.Request) {
	rows, e := h.db.RemoteAssignments(r.Context(), h.now())
	if e != nil {
		h.remoteAgentError(w, r, e)
		return
	}
	agents, e := h.db.RemoteAgentStatuses(r.Context(), h.remoteAgentSince, h.now())
	if e != nil {
		h.remoteAgentError(w, r, e)
		return
	}
	for i := range rows {
		if rows[i].State == "observed_ready" {
			rows[i].State = "awaiting_heartbeat"
			if h.remoteAgentTrust != nil {
				for _, a := range agents {
					if a.NodeID == rows[i].Definition.NodeID && a.State == "online" && a.Credential != nil && a.Credential.Fingerprint == rows[i].Definition.Fingerprint {
						rows[i].State = "observed_ready"
						break
					}
				}
			}
		}
	}
	writeJSON(w, map[string]any{"items": rows, "listener_enabled": h.remoteAgentTrust != nil})
}
func (h *HumanAuth) remoteAssignmentRevision(w http.ResponseWriter, r *http.Request) {
	rev, e := strconv.ParseUint(r.PathValue("revision"), 10, 63)
	if e != nil {
		writeError(w, r, 400, "invalid_revision")
		return
	}
	out, e := h.db.RemoteAssignmentRevision(r.Context(), r.PathValue("id"), rev)
	if e != nil {
		h.remoteAgentError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) remoteAssignmentPut(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var body struct {
		Definition       store.RemoteAssignment `json:"definition"`
		ExpectedRevision *uint64                `json:"expected_revision"`
	}
	if status, code := DecodeJSON(w, r, &body); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if body.ExpectedRevision == nil || body.Definition.ID != r.PathValue("id") {
		writeError(w, r, 400, "invalid_assignment")
		return
	}
	if body.Definition.Enabled && h.remoteAgentTrust == nil {
		writeError(w, r, 503, "agent_listener_disabled")
		return
	}
	out, e := h.db.PutRemoteAssignment(r.Context(), actor(r), body.Definition, *body.ExpectedRevision, h.now())
	if e != nil {
		h.remoteAgentError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) remoteOperationQueue(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	if h.remoteAgentTrust == nil {
		writeError(w, r, 503, "agent_listener_disabled")
		return
	}
	var task remoteagent.Task
	if status, code := DecodeJSON(w, r, &task); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if task.AssignmentID != r.PathValue("id") {
		writeError(w, r, 400, "invalid_assignment")
		return
	}
	out, e := h.db.QueueRemoteOperation(r.Context(), actor(r), task, h.now())
	if e != nil {
		h.remoteAgentError(w, r, e)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(202)
	writeJSON(w, out)
}
func (h *HumanAuth) remoteOperationGet(w http.ResponseWriter, r *http.Request) {
	out, e := h.db.RemoteOperation(r.Context(), r.PathValue("id"), h.now())
	if e != nil {
		h.remoteAgentError(w, r, e)
		return
	}
	writeJSON(w, out)
}
