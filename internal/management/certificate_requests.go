package management

import (
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"net/http"
)

func (h *HumanAuth) registerRequests(m *http.ServeMux, protect func(security.Permission, http.HandlerFunc) http.HandlerFunc) {
	for pattern, fn := range map[string]http.HandlerFunc{
		"GET /management/v1/certificate-requests":              h.requestList,
		"GET /management/v1/certificate-requests/{id}":         h.requestInspect,
		"POST /management/v1/certificate-requests/generate":    h.requestGenerate,
		"POST /management/v1/certificate-requests/import":      h.requestImport,
		"POST /management/v1/certificate-requests/{id}/sign":   h.requestSign,
		"POST /management/v1/certificate-requests/{id}/cancel": h.requestCancel,
		"GET /management/v1/certificates/{id}/public-chain":    h.csrPublicChain,
	} {
		m.HandleFunc(pattern, protect(security.CertificateIssue, fn))
	}
}
func (h *HumanAuth) requestList(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	out, e := h.vault.ListRequests(r.Context(), actor(r), after, limit, h.now())
	next := ""
	if len(out) == limit {
		next = out[len(out)-1].ID
	}
	h.vaultResult(w, r, map[string]any{"items": out, "next_cursor": next}, e, "certificate.csr.list")
}
func (h *HumanAuth) requestInspect(w http.ResponseWriter, r *http.Request) {
	out, e := h.vault.InspectRequest(r.Context(), actor(r), r.PathValue("id"), h.now())
	h.vaultResult(w, r, out, e, "certificate.csr.inspect")
}
func (h *HumanAuth) requestGenerate(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var in store.CSRCreate
	if s, code := DecodeJSON(w, r, &in); s != 0 {
		writeError(w, r, s, code)
		return
	}
	out, e := h.vault.CreateRequest(r.Context(), actor(r), in, h.now())
	if e == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
	}
	h.vaultResult(w, r, out, e, "certificate.csr.generate")
}
func (h *HumanAuth) requestImport(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var in store.CSRImport
	if s, code := DecodeJSON(w, r, &in); s != 0 {
		writeError(w, r, s, code)
		return
	}
	out, e := h.vault.ImportRequest(r.Context(), actor(r), in, h.now())
	if e == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
	}
	h.vaultResult(w, r, out, e, "certificate.csr.import")
}
func (h *HumanAuth) requestSign(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var in store.CSRSign
	if s, code := DecodeJSON(w, r, &in); s != 0 {
		writeError(w, r, s, code)
		return
	}
	out, e := h.vault.SignRequest(r.Context(), actor(r), r.PathValue("id"), in, h.now())
	if e == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
	}
	h.vaultResult(w, r, out, e, "certificate.csr.sign")
}
func (h *HumanAuth) requestCancel(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var in store.CSRRevision
	if s, code := DecodeJSON(w, r, &in); s != 0 {
		writeError(w, r, s, code)
		return
	}
	e := h.vault.CancelRequest(r.Context(), actor(r), r.PathValue("id"), in, h.now())
	if e != nil {
		h.storeError(w, r, e, "certificate.csr.cancel", actor(r).UserID)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (h *HumanAuth) csrPublicChain(w http.ResponseWriter, r *http.Request) {
	chain, e := h.vault.PublicCSRChain(r.Context(), actor(r), r.PathValue("id"), h.now())
	h.vaultResult(w, r, map[string]string{"certificate_pem": chain}, e, "certificate.csr.public-chain")
}
