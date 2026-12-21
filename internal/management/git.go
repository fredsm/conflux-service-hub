package management

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/gitconfig"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (h *HumanAuth) gitError(w http.ResponseWriter, r *http.Request, e error) {
	switch {
	case errors.Is(e, gitconfig.ErrInvalid), errors.Is(e, software.ErrInvalid):
		writeError(w, r, 400, "invalid_git_configuration")
	case errors.Is(e, gitconfig.ErrLimit):
		writeError(w, r, 409, "git_limit")
	case errors.Is(e, gitconfig.ErrBusy):
		writeError(w, r, 409, "git_refresh_busy")
	case errors.Is(e, gitconfig.ErrProvider):
		writeError(w, r, 502, "git_provider_unavailable")
	case errors.Is(e, store.ErrConflict):
		writeError(w, r, 409, "revision_conflict")
	default:
		h.storeError(w, r, e, "git", actor(r).UserID)
	}
}

func (h *HumanAuth) registerGit(mux *http.ServeMux, protect protectFunc) {
	root := "/management/v1/git-repositories"
	mux.HandleFunc("GET "+root, protect(security.GitRead, h.gitList))
	mux.HandleFunc("GET "+root+"/{id}", protect(security.GitRead, h.gitGet))
	mux.HandleFunc("GET "+root+"/{id}/revisions/{revision}", protect(security.GitRead, h.gitGet))
	mux.HandleFunc("PUT "+root+"/{id}", protect(security.GitWrite, h.gitPut))
	mux.HandleFunc("GET "+root+"/{id}/revisions/{revision}/credential-grant", protect(security.GitRead, h.gitGrantGet))
	mux.HandleFunc("PUT "+root+"/{id}/revisions/{revision}/credential-grant", protect(security.GitTrustWrite, h.gitGrant))
	mux.HandleFunc("GET "+root+"/{id}/status", protect(security.GitRead, h.gitStatus))
	mux.HandleFunc("POST "+root+"/{id}/refresh", protect(security.GitWrite, h.gitRefresh))
	mux.HandleFunc("GET "+root+"/{id}/snapshots", protect(security.GitRead, h.gitSnapshots))
	mux.HandleFunc("GET "+root+"/{id}/snapshots/{snapshot}", protect(security.GitRead, h.gitSnapshot))
	mux.HandleFunc("GET "+root+"/{id}/snapshots/{snapshot}/file", protect(security.GitRead, h.gitFile))
	mux.HandleFunc("POST "+root+"/{id}/snapshots/{snapshot}/import", protect(security.GitWrite, h.gitImport))
	mux.HandleFunc("GET /management/v1/blueprints/{id}/revisions/{revision}/git-source", protect(security.GitRead, h.gitSource))
}

func gitRevision(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	v, e := strconv.ParseUint(r.PathValue("revision"), 10, 63)
	if e != nil || v == 0 || v > gitconfig.MaxRevisions {
		writeError(w, r, 400, "invalid_revision")
		return 0, false
	}
	return v, true
}
func (h *HumanAuth) gitList(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	rows, e := h.db.ListGitRepositories(r.Context(), after, limit)
	if e != nil {
		h.gitError(w, r, e)
		return
	}
	next := ""
	if len(rows) == limit {
		next = rows[len(rows)-1].Definition.ID
	}
	writeJSON(w, map[string]any{"items": rows, "next_cursor": next, "providers": []string{"github"}, "automatic_refresh": false})
}
func (h *HumanAuth) gitGet(w http.ResponseWriter, r *http.Request) {
	var v uint64
	if r.PathValue("revision") != "" {
		var ok bool
		v, ok = gitRevision(w, r)
		if !ok {
			return
		}
	}
	out, e := h.db.GitRepository(r.Context(), r.PathValue("id"), v)
	if e != nil {
		h.gitError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) gitPut(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var b struct {
		Definition       gitconfig.Repository `json:"definition"`
		ExpectedRevision *uint64              `json:"expected_revision"`
	}
	if status, code := DecodeJSON(w, r, &b); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if b.ExpectedRevision == nil || b.Definition.ID != r.PathValue("id") || b.Definition.Validate() != nil {
		writeError(w, r, 400, "invalid_git_configuration")
		return
	}
	out, e := h.db.PutGitRepository(r.Context(), actor(r), b.Definition, *b.ExpectedRevision, h.now())
	if e != nil {
		h.gitError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) gitGrantGet(w http.ResponseWriter, r *http.Request) {
	v, ok := gitRevision(w, r)
	if !ok {
		return
	}
	if _, e := h.db.GitRepository(r.Context(), r.PathValue("id"), v); e != nil {
		h.gitError(w, r, e)
		return
	}
	out, e := h.db.GitCredentialGranted(r.Context(), r.PathValue("id"), v)
	if e != nil {
		h.gitError(w, r, e)
		return
	}
	writeJSON(w, map[string]bool{"granted": out})
}
func (h *HumanAuth) gitGrant(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	v, ok := gitRevision(w, r)
	if !ok {
		return
	}
	var b struct {
		Allow *bool `json:"allow"`
	}
	if status, code := DecodeJSON(w, r, &b); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if b.Allow == nil {
		writeError(w, r, 400, "invalid_git_configuration")
		return
	}
	if e := h.db.SetGitCredentialGrant(r.Context(), actor(r), r.PathValue("id"), v, *b.Allow, h.now()); e != nil {
		h.gitError(w, r, e)
		return
	}
	w.WriteHeader(204)
}
func (h *HumanAuth) gitStatus(w http.ResponseWriter, r *http.Request) {
	out, e := h.db.GitStatus(r.Context(), r.PathValue("id"))
	if e != nil {
		h.gitError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) gitRefresh(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var b struct {
		ExpectedRevision uint64 `json:"expected_revision"`
	}
	if status, code := DecodeJSON(w, r, &b); status != 0 {
		writeError(w, r, status, code)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(50 * time.Second))
	out, e := h.db.RefreshGit(r.Context(), h.vault, actor(r), r.PathValue("id"), b.ExpectedRevision, h.now)
	if e != nil {
		h.gitError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) gitSnapshots(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	if _, e := h.db.GitRepository(r.Context(), r.PathValue("id"), 0); e != nil {
		h.gitError(w, r, e)
		return
	}
	rows, e := h.db.ListGitSnapshots(r.Context(), r.PathValue("id"), after, limit)
	if e != nil {
		h.gitError(w, r, e)
		return
	}
	next := ""
	if len(rows) == limit {
		next = rows[len(rows)-1].ID
	}
	writeJSON(w, map[string]any{"items": rows, "next_cursor": next})
}
func (h *HumanAuth) gitSnapshot(w http.ResponseWriter, r *http.Request) {
	out, e := h.db.GitSnapshot(r.Context(), r.PathValue("id"), r.PathValue("snapshot"))
	if e != nil {
		h.gitError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) gitFile(w http.ResponseWriter, r *http.Request) {
	d, src, e := h.db.GitBlueprintFile(r.Context(), r.PathValue("id"), r.PathValue("snapshot"), r.URL.Query().Get("path"))
	if e != nil {
		h.gitError(w, r, e)
		return
	}
	writeJSON(w, map[string]any{"definition": d, "source": src})
}
func (h *HumanAuth) gitImport(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var b struct {
		Path             string  `json:"path"`
		ExpectedRevision *uint64 `json:"expected_revision"`
	}
	if status, code := DecodeJSON(w, r, &b); status != 0 {
		writeError(w, r, status, code)
		return
	}
	if b.ExpectedRevision == nil {
		writeError(w, r, 400, "invalid_revision")
		return
	}
	out, e := h.db.ImportGitBlueprint(r.Context(), actor(r), r.PathValue("id"), r.PathValue("snapshot"), b.Path, *b.ExpectedRevision, h.now())
	if e != nil {
		h.gitError(w, r, e)
		return
	}
	writeJSON(w, out)
}
func (h *HumanAuth) gitSource(w http.ResponseWriter, r *http.Request) {
	v, ok := gitRevision(w, r)
	if !ok {
		return
	}
	out, e := h.db.GitBlueprintProvenance(r.Context(), r.PathValue("id"), v)
	if e != nil {
		h.gitError(w, r, e)
		return
	}
	writeJSON(w, out)
}
