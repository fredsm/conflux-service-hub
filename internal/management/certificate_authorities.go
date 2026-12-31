package management

import (
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"net/http"
)

func (h *HumanAuth) registerAuthorities(m *http.ServeMux, protect func(security.Permission, http.HandlerFunc) http.HandlerFunc) {
	m.HandleFunc("POST /management/v1/certificate-authorities/{id}/issue", protect(security.CertificateIssue, h.authorityIssue))
	for pattern, fn := range map[string]http.HandlerFunc{
		"GET /management/v1/certificate-authorities":              h.authorities,
		"GET /management/v1/certificate-authorities/{id}":         h.authority,
		"POST /management/v1/certificate-authorities":             h.authorityCreate,
		"POST /management/v1/certificate-authorities/{id}/retire": h.authorityRetire,
	} {
		m.HandleFunc(pattern, protect(security.CAWrite, fn))
	}
}
func (h *HumanAuth) authorities(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	out, e := h.vault.ListAuthorities(r.Context(), actor(r), after, limit, h.now())
	next := ""
	if len(out) == limit {
		next = out[len(out)-1].ID
	}
	h.vaultResult(w, r, map[string]any{"items": out, "next_cursor": next}, e, "certificate.authority.list")
}
func (h *HumanAuth) authority(w http.ResponseWriter, r *http.Request) {
	out, e := h.vault.InspectAuthority(r.Context(), actor(r), r.PathValue("id"), h.now())
	h.vaultResult(w, r, out, e, "certificate.authority.inspect")
}
func (h *HumanAuth) authorityCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var in store.AuthorityCreate
	if s, code := DecodeJSON(w, r, &in); s != 0 {
		writeError(w, r, s, code)
		return
	}
	out, e := h.vault.CreateAuthority(r.Context(), actor(r), in, h.now())
	if e == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
	}
	h.vaultResult(w, r, out, e, "certificate.authority.create")
}
func (h *HumanAuth) authorityRetire(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var in struct {
		ExpectedRevision int64 `json:"expected_revision"`
	}
	if s, code := DecodeJSON(w, r, &in); s != 0 {
		writeError(w, r, s, code)
		return
	}
	out, e := h.vault.RetireAuthority(r.Context(), actor(r), r.PathValue("id"), in.ExpectedRevision, h.now())
	h.vaultResult(w, r, out, e, "certificate.authority.retire")
}

func (h *HumanAuth) authorityIssue(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var in store.CertificateIssue
	if s, code := DecodeJSON(w, r, &in); s != 0 {
		writeError(w, r, s, code)
		return
	}
	out, e := h.vault.IssueCertificate(r.Context(), actor(r), r.PathValue("id"), in, h.now())
	if e == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
	}
	h.vaultResult(w, r, out, e, "certificate.issue")
}
