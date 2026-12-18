package management

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func (h *HumanAuth) registerPipelines(mux *http.ServeMux, protect protectFunc) {
	for path, fn := range map[string]http.HandlerFunc{
		"GET /management/v1/pipeline-operations":                           h.pipelineCatalog,
		"GET /management/v1/pipelines":                                     h.pipelineList,
		"GET /management/v1/pipelines/{id}/history":                        h.pipelineHistory,
		"GET /management/v1/pipelines/{id}/revisions/{revision}":           h.pipelineRevision,
		"GET /management/v1/pipelines/{id}/revisions/{revision}/consumers": h.pipelineConsumers,
		"GET /management/v1/pipeline-drafts":                               h.pipelineDraftList,
		"GET /management/v1/pipeline-drafts/{id}":                          h.pipelineDraft,
	} {
		mux.HandleFunc(path, protect(security.FluxRead, fn))
	}
	for path, fn := range map[string]http.HandlerFunc{
		"PUT /management/v1/pipeline-drafts/{id}":           h.pipelineDraftPut,
		"DELETE /management/v1/pipeline-drafts/{id}":        h.pipelineDraftDelete,
		"POST /management/v1/pipeline-drafts/{id}/validate": h.pipelineDraftValidate,
		"POST /management/v1/pipeline-drafts/{id}/publish":  h.pipelinePublish,
	} {
		mux.HandleFunc(path, protect(security.FluxWrite, fn))
	}
}
func (h *HumanAuth) pipelineResult(w http.ResponseWriter, r *http.Request, out any, err error) {
	switch {
	case err == nil:
		writeJSON(w, out)
	case errors.Is(err, store.ErrConflict):
		writeError(w, r, 409, "revision_conflict")
	case errors.Is(err, processing.ErrDefinition):
		writeError(w, r, 400, "invalid_pipeline_definition")
	default:
		h.storeError(w, r, err, "pipeline", actor(r).UserID)
	}
}
func (h *HumanAuth) pipelineCatalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"items": processing.Catalog()})
}
func (h *HumanAuth) pipelineList(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	out, err := h.db.ListPipelines(r.Context(), after, limit)
	next := ""
	if len(out) == limit {
		next = out[len(out)-1].Definition.ID
	}
	h.pipelineResult(w, r, map[string]any{"items": out, "next_cursor": next}, err)
}
func (h *HumanAuth) pipelineDraftList(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	out, err := h.db.ListPipelineDrafts(r.Context(), after, limit)
	next := ""
	if len(out) == limit {
		next = out[len(out)-1].Definition.ID
	}
	h.pipelineResult(w, r, map[string]any{"items": out, "next_cursor": next}, err)
}
func (h *HumanAuth) pipelineDraft(w http.ResponseWriter, r *http.Request) {
	out, err := h.db.PipelineDraft(r.Context(), r.PathValue("id"))
	h.pipelineResult(w, r, out, err)
}
func pipelineRevisionNumber(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	n, err := strconv.ParseUint(r.PathValue("revision"), 10, 63)
	if err != nil || n == 0 {
		writeError(w, r, 400, "invalid_revision")
		return 0, false
	}
	return n, true
}
func (h *HumanAuth) pipelineRevision(w http.ResponseWriter, r *http.Request) {
	n, ok := pipelineRevisionNumber(w, r)
	if !ok {
		return
	}
	out, err := h.db.PipelineRevision(r.Context(), r.PathValue("id"), n)
	h.pipelineResult(w, r, out, err)
}
func (h *HumanAuth) pipelineHistory(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	var cursor uint64
	if after != "" {
		var err error
		cursor, err = strconv.ParseUint(after, 10, 63)
		if err != nil {
			writeError(w, r, 400, "invalid_cursor")
			return
		}
	}
	out, err := h.db.PipelineHistory(r.Context(), r.PathValue("id"), cursor, limit)
	next := ""
	if len(out) == limit {
		next = strconv.FormatUint(out[len(out)-1].Revision, 10)
	}
	h.pipelineResult(w, r, map[string]any{"items": out, "next_cursor": next}, err)
}
func (h *HumanAuth) pipelineConsumers(w http.ResponseWriter, r *http.Request) {
	n, ok := pipelineRevisionNumber(w, r)
	if !ok {
		return
	}
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	if after != "" {
		writeError(w, r, 400, "invalid_cursor")
		return
	}
	if _, err := h.db.PipelineRevision(r.Context(), r.PathValue("id"), n); err != nil {
		h.pipelineResult(w, r, nil, err)
		return
	}
	out, err := h.db.PipelineConsumers(r.Context(), r.PathValue("id"), n, limit)
	h.pipelineResult(w, r, map[string]any{"items": out, "possibly_truncated": len(out) == limit}, err)
}
func (h *HumanAuth) pipelineDraftPut(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var body struct {
		Definition    json.RawMessage `json:"definition"`
		BaseRevision  *uint64         `json:"base_revision"`
		ExpectedToken string          `json:"expected_token"`
	}
	if s, c := DecodeJSON(w, r, &body); s != 0 {
		writeError(w, r, s, c)
		return
	}
	d, err := processing.Decode(body.Definition)
	if err != nil || d.ID != r.PathValue("id") || body.BaseRevision == nil || len(body.ExpectedToken) > 64 {
		writeError(w, r, 400, "invalid_pipeline_definition")
		return
	}
	out, err := h.db.SavePipelineDraftAuthorized(r.Context(), actor(r), d, *body.BaseRevision, body.ExpectedToken, h.now())
	h.pipelineResult(w, r, out, err)
}
func (h *HumanAuth) pipelineDraftDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	token := r.Header.Get("If-Match")
	if len(token) != 64 {
		writeError(w, r, 400, "invalid_draft_token")
		return
	}
	if err := h.db.DeletePipelineDraftAuthorized(r.Context(), actor(r), r.PathValue("id"), token, h.now()); err != nil {
		h.pipelineResult(w, r, nil, err)
		return
	}
	w.WriteHeader(204)
}
func (h *HumanAuth) pipelineDraftValidate(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	token, ok := readDraftToken(w, r)
	if !ok {
		return
	}
	d, err := h.db.ValidatePipelineDraftAuthorized(r.Context(), actor(r), r.PathValue("id"), token, h.now())
	if err != nil {
		h.pipelineResult(w, r, nil, err)
		return
	}
	p, err := processing.Compile(d.Definition)
	if err != nil {
		h.pipelineResult(w, r, nil, err)
		return
	}
	writeJSON(w, map[string]any{"valid": true, "output_format": p.OutputFormat(), "output_media_type": p.OutputMediaType(), "requires_vault": len(p.CryptoUses()) != 0})
}
func (h *HumanAuth) pipelinePublish(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	token, ok := readDraftToken(w, r)
	if !ok {
		return
	}
	out, err := h.db.PublishPipelineAuthorized(r.Context(), actor(r), r.PathValue("id"), token, h.now())
	h.pipelineResult(w, r, out, err)
}
