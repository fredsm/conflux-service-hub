package management

import (
	"net/http"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (h *HumanAuth) registerCertificateManager(m *http.ServeMux, protect func(security.Permission, http.HandlerFunc) http.HandlerFunc) {
	if h.vault == nil {
		return
	}
	h.registerAuthorities(m, protect)
	h.registerRequests(m, protect)
	for pattern, fn := range map[string]http.HandlerFunc{
		"GET /management/v1/certificates":              h.certificateMaterials,
		"GET /management/v1/certificates/{id}":         h.certificateMaterial,
		"POST /management/v1/certificates/import":      h.certificateImport,
		"POST /management/v1/certificates/self-signed": h.certificateGenerate,
	} {
		m.HandleFunc(pattern, protect(security.VaultWrite, fn))
	}
}
func (h *HumanAuth) certificateMaterials(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	out, e := h.vault.ListCertificateMaterials(r.Context(), actor(r), after, limit, h.now())
	next := ""
	if len(out) == limit {
		next = out[len(out)-1].ID
	}
	h.vaultResult(w, r, map[string]any{"items": out, "next_cursor": next}, e, "certificate.list")
}
func (h *HumanAuth) certificateMaterial(w http.ResponseWriter, r *http.Request) {
	out, e := h.vault.InspectCertificateMaterial(r.Context(), actor(r), r.PathValue("id"), h.now())
	h.vaultResult(w, r, out, e, "certificate.inspect")
}
func (h *HumanAuth) certificateImport(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var in store.CertificateImport
	if s, code := DecodeJSON(w, r, &in); s != 0 {
		writeError(w, r, s, code)
		return
	}
	out, e := h.vault.ImportCertificateMaterial(r.Context(), actor(r), in, h.now())
	if e == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
	}
	h.vaultResult(w, r, out, e, "certificate.import")
}
func (h *HumanAuth) certificateGenerate(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var in store.CertificateGenerate
	if s, code := DecodeJSON(w, r, &in); s != 0 {
		writeError(w, r, s, code)
		return
	}
	out, e := h.vault.GenerateCertificateMaterial(r.Context(), actor(r), in, h.now())
	if e == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
	}
	h.vaultResult(w, r, out, e, "certificate.generate")
}
