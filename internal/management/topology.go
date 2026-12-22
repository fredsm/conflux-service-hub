package management

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

func (h *HumanAuth) registerTopology(mux *http.ServeMux, protect protectFunc) {
	h.registerRemoteAgents(mux, protect)
	h.registerRemoteWork(mux, protect)
	mux.HandleFunc("GET /management/v1/topology/nodes", protect(security.TopologyRead, h.topologyNodes))
	mux.HandleFunc("GET /management/v1/topology/nodes/{id}/revisions/{revision}", protect(security.TopologyRead, h.topologyNodeRevision))
	mux.HandleFunc("PUT /management/v1/topology/nodes/{id}", protect(security.TopologyWrite, h.topologyNodePut))
	mux.HandleFunc("GET /management/v1/topology/fluxes/{id}", protect(security.TopologyRead, h.topologyFlux))
	mux.HandleFunc("GET /management/v1/topology/deployments/{id}", protect(security.TopologyRead, h.topologyDeployment))
	mux.HandleFunc("POST /management/v1/topology/placement/preview", protect(security.TopologyRead, h.topologyPlacement))
}
func (h *HumanAuth) topologyError(w http.ResponseWriter, r *http.Request, e error) {
	switch {
	case errors.Is(e, topology.ErrInvalid) || errors.Is(e, blueprint.ErrInvalid):
		writeError(w, r, 400, "invalid_topology")
	case errors.Is(e, store.ErrConflict):
		writeError(w, r, 409, "revision_conflict")
	default:
		h.storeError(w, r, e, "topology", actor(r).UserID)
	}
}
func (h *HumanAuth) topologyNodes(w http.ResponseWriter, r *http.Request) {
	var rows []topology.NodeView
	var e error
	if h.orchestrator != nil {
		rows, e = h.orchestrator.TopologyNodes(r.Context())
	} else {
		rows, e = h.db.TopologyViews(r.Context(), nil, false)
	}
	if e != nil {
		h.topologyError(w, r, e)
		return
	}
	agents, e := h.db.RemoteAgentStatuses(r.Context(), h.remoteAgentSince, h.now())
	if e != nil {
		h.topologyError(w, r, e)
		return
	}
	for i := range rows {
		for _, a := range agents {
			if rows[i].Definition.ID == a.NodeID && rows[i].Revision == a.NodeRevision {
				rows[i].State = a.State
				if h.remoteAgentTrust != nil && a.State == "online" && a.Credential != nil && a.Credential.Report != nil {
					rows[i].Capabilities = append([]topology.Capability(nil), a.Credential.Report.Capabilities...)
				}
			}
		}
	}
	writeJSON(w, map[string]any{"items": rows, "remote_execution_available": false, "remote_assignment_available": h.remoteAgentTrust != nil, "agent_listener_enabled": h.remoteAgentTrust != nil})
}
func (h *HumanAuth) topologyNodeRevision(w http.ResponseWriter, r *http.Request) {
	rev, e := strconv.ParseUint(r.PathValue("revision"), 10, 63)
	if e != nil {
		writeError(w, r, 400, "invalid_revision")
		return
	}
	out, e := h.db.TopologyNodeRevision(r.Context(), r.PathValue("id"), rev)
	if e != nil {
		h.topologyError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) topologyNodePut(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var body struct {
		Definition       topology.Node `json:"definition"`
		ExpectedRevision *uint64       `json:"expected_revision"`
	}
	if status, code := DecodeJSON(w, r, &body); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if body.ExpectedRevision == nil || body.Definition.ID != r.PathValue("id") {
		writeError(w, r, 400, "invalid_topology")
		return
	}
	out, e := h.db.PutTopologyNode(r.Context(), actor(r), body.Definition, *body.ExpectedRevision, h.now())
	if e != nil {
		h.topologyError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) topologyFlux(w http.ResponseWriter, r *http.Request) {
	out, e := h.db.FluxTopology(r.Context(), r.PathValue("id"))
	if e != nil {
		h.topologyError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) topologyDeployment(w http.ResponseWriter, r *http.Request) {
	out, e := h.db.DeploymentTopology(r.Context(), r.PathValue("id"))
	if e != nil {
		h.topologyError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) topologyPlacement(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var body store.PlacementRequest
	if status, code := DecodeJSON(w, r, &body); status != 0 {
		writeError(w, r, status, code)
		return
	}
	var out store.PlacementPlan
	var e error
	if h.orchestrator != nil {
		out, e = h.orchestrator.PreviewPlacement(r.Context(), body, h.now())
	} else {
		out, e = h.db.PreviewPlacement(r.Context(), body, nil, false, h.now())
	}
	if e != nil {
		h.topologyError(w, r, e)
		return
	}
	writeJSON(w, out)
}
