package management

import (
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"net/http"
	"strings"
)

func agentError(w http.ResponseWriter, r *http.Request, e error) {
	switch {
	case errors.Is(e, store.ErrDenied), errors.Is(e, store.ErrNotFound):
		writeError(w, r, 403, "agent_denied")
	case errors.Is(e, software.ErrInvalid):
		writeError(w, r, 400, "invalid_agent_request")
	case errors.Is(e, store.ErrConflict), errors.Is(e, software.ErrBusy):
		writeError(w, r, 409, "agent_conflict")
	default:
		writeError(w, r, 503, "agent_unavailable")
	}
}
func (h *HumanAuth) registerSoftwareAgent(mux *http.ServeMux, root string) {
	agent := func(fn func(http.ResponseWriter, *http.Request, string, []byte)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			id := r.PathValue("target")
			if !security.ValidPolicyID(id) || !secureRequest(r) {
				writeError(w, r, 401, "authentication_required")
				return
			}
			if !h.machineLimiter.Allow(h.now(), peer(r)) {
				w.Header().Set("Retry-After", "60")
				writeError(w, r, 429, "client_rate_limited")
				return
			}
			headers := r.Header.Values("Authorization")
			if _, e := r.Cookie(sessionCookie); e == nil || len(headers) != 1 {
				writeError(w, r, 401, "authentication_required")
				return
			}
			scheme, raw, ok := strings.Cut(headers[0], " ")
			if !ok || !strings.EqualFold(scheme, "Bearer") {
				writeError(w, r, 401, "authentication_required")
				return
			}
			hash, ok := security.ClientTokenHash(raw)
			if !ok {
				writeError(w, r, 401, "authentication_required")
				return
			}
			defer clear(hash)
			if !h.softwareDeployment || h.softwareAcquisition == nil {
				writeError(w, r, 503, "software_deployment_unavailable")
				return
			}
			fn(w, r, id, hash)
		}
	}
	path := root + "/agent/targets/{target}"
	mux.HandleFunc("POST "+path+"/claim", agent(func(w http.ResponseWriter, r *http.Request, id string, hash []byte) {
		if r.ContentLength != 0 {
			writeError(w, r, 400, "invalid_agent_request")
			return
		}
		claim, e := h.db.ClaimSoftwareAgent(r.Context(), id, hash, h.now())
		if e != nil {
			agentError(w, r, e)
			return
		}
		if claim == nil {
			w.WriteHeader(204)
			return
		}
		writeJSON(w, claim)
	}))
	mux.HandleFunc("POST "+path+"/admit", agent(func(w http.ResponseWriter, r *http.Request, id string, hash []byte) {
		var input software.AgentAdmission
		if status, code := DecodeJSON(w, r, &input); status != 0 {
			writeError(w, r, status, code)
			return
		}
		if e := h.db.AdmitSoftwareAgent(r.Context(), id, hash, input, h.now()); e != nil {
			agentError(w, r, e)
			return
		}
		w.WriteHeader(204)
	}))
	mux.HandleFunc("POST "+path+"/receipt", agent(func(w http.ResponseWriter, r *http.Request, id string, hash []byte) {
		var receipt software.LifecycleReceipt
		if status, code := DecodeJSON(w, r, &receipt); status != 0 {
			writeError(w, r, status, code)
			return
		}
		if _, e := h.db.ImportAgentReceipt(r.Context(), id, hash, receipt, h.now()); e != nil {
			agentError(w, r, e)
			return
		}
		w.WriteHeader(204)
	}))
}
