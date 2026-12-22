package management

import (
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/remoteagent"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (h *HumanAuth) AttachRemoteAgentTrust(roots *x509.CertPool, since time.Time) {
	if roots != nil {
		h.remoteAgentTrust = roots.Clone()
		h.remoteAgentSince = since
	}
}
func (h *HumanAuth) registerRemoteAgents(mux *http.ServeMux, protect protectFunc) {
	mux.HandleFunc("GET /management/v1/topology/agents", protect(security.TopologyRead, h.remoteAgentStatuses))
	mux.HandleFunc("GET /management/v1/topology/nodes/{id}/agent-credentials", protect(security.TopologyRead, h.remoteAgentCredentials))
	mux.HandleFunc("POST /management/v1/topology/nodes/{id}/agent-credentials", protect(security.RemoteAgentWrite, h.remoteAgentEnroll))
	mux.HandleFunc("DELETE /management/v1/topology/nodes/{id}/agent-credentials/{fingerprint}", protect(security.RemoteAgentWrite, h.remoteAgentRevoke))
}
func (h *HumanAuth) remoteAgentError(w http.ResponseWriter, r *http.Request, e error) {
	switch {
	case errors.Is(e, remoteagent.ErrInvalid):
		writeError(w, r, 400, "invalid_agent_configuration")
	case errors.Is(e, store.ErrConflict):
		writeError(w, r, 409, "agent_conflict")
	default:
		h.storeError(w, r, e, "remote_agent", actor(r).UserID)
	}
}
func (h *HumanAuth) remoteAgentStatuses(w http.ResponseWriter, r *http.Request) {
	rows, e := h.db.RemoteAgentStatuses(r.Context(), h.remoteAgentSince, h.now())
	if e != nil {
		h.remoteAgentError(w, r, e)
		return
	}
	writeJSON(w, map[string]any{"items": rows, "listener_enabled": h.remoteAgentTrust != nil, "remote_execution_available": false, "remote_assignment_available": h.remoteAgentTrust != nil})
}
func (h *HumanAuth) remoteAgentCredentials(w http.ResponseWriter, r *http.Request) {
	rows, e := h.db.RemoteAgentCredentials(r.Context(), r.PathValue("id"))
	if e != nil {
		h.remoteAgentError(w, r, e)
		return
	}
	writeJSON(w, map[string]any{"items": rows})
}
func (h *HumanAuth) remoteAgentEnroll(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	if h.remoteAgentTrust == nil {
		writeError(w, r, 503, "agent_listener_disabled")
		return
	}
	var body store.AgentEnrollment
	if status, code := DecodeJSON(w, r, &body); status != 0 {
		writeError(w, r, status, code)
		return
	}
	out, e := h.db.EnrollRemoteAgent(r.Context(), actor(r), r.PathValue("id"), body, h.remoteAgentTrust, h.now())
	if e != nil {
		h.remoteAgentError(w, r, e)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(201)
	writeJSON(w, out)
}
func (h *HumanAuth) remoteAgentRevoke(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	if e := h.db.RevokeRemoteAgent(r.Context(), actor(r), r.PathValue("id"), r.PathValue("fingerprint"), h.now()); e != nil {
		h.remoteAgentError(w, r, e)
		return
	}
	w.WriteHeader(204)
}
