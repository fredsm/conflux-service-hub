package management

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func (h *HumanAuth) AttachOrchestrator(m *orchestrator.Manager) { h.orchestrator = m }
func (h *HumanAuth) registerFlux(mux *http.ServeMux, protect protectFunc) {
	if h.orchestrator == nil {
		return
	}
	h.registerWorkerGroups(mux,protect)
	for p, f := range map[string]http.HandlerFunc{
		"GET /management/v1/fluxes/{id}":              h.fluxGet,
		"GET /management/v1/fluxes/{id}/history":      h.fluxHistory,
		"GET /management/v1/fluxes/{id}/http-metrics": h.fluxHTTPMetrics,
		"GET /management/v1/flux-drafts":              h.draftList,
		"GET /management/v1/flux-drafts/{id}":         h.draftGet,
	} {
		mux.HandleFunc(p, protect(security.FluxRead, f))
	}
	for p, f := range map[string]http.HandlerFunc{
		"PUT /management/v1/flux-drafts/{id}":           h.draftPut,
		"DELETE /management/v1/flux-drafts/{id}":        h.draftDelete,
		"POST /management/v1/flux-drafts/{id}/validate": h.draftValidate,
		"POST /management/v1/flux-drafts/{id}/activate": h.draftActivate,
		"POST /management/v1/fluxes/{id}/enabled":       h.fluxEnable,
		"POST /management/v1/fluxes/{id}/rollback":      h.fluxRollback,
		"POST /management/v1/fluxes/{id}/cache/purge":   h.fluxCachePurge,
	} {
		mux.HandleFunc(p, protect(security.FluxWrite, f))
	}
}
func (h *HumanAuth) fluxCachePurge(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var body struct {
		ExpectedRevision uint64 `json:"expected_revision"`
	}
	if s, c := DecodeJSON(w, r, &body); s != 0 {
		writeError(w, r, s, c)
		return
	}
	if body.ExpectedRevision == 0 || body.ExpectedRevision >= 1<<63 {
		writeError(w, r, 400, "invalid_revision")
		return
	}
	id := r.PathValue("id")
	if err := h.orchestrator.PurgeCDNCache(r.Context(), actor(r), id, body.ExpectedRevision, h.now()); err != nil {
		h.fluxError(w, r, err, "flux.cache.purge", store.FluxRecord{})
		return
	}
	writeJSON(w, map[string]any{"purged": true, "revision": body.ExpectedRevision})
}
func (h *HumanAuth) fluxError(w http.ResponseWriter, r *http.Request, e error, action string, rec store.FluxRecord) {
	switch {
	case errors.Is(e, store.ErrConflict):
		writeError(w, r, 409, "revision_conflict")
	case errors.Is(e, flux.ErrPlacement) || errors.Is(e, flux.ErrHTTPSettings) || errors.Is(e, flux.ErrCDNSettings) || errors.Is(e, flux.ErrFileSettings) || errors.Is(e, flux.ErrNetworkSettings) || errors.Is(e, connectivity.ErrReference) || errors.Is(e, store.ErrVaultInvalid) || errors.Is(e, processing.ErrDefinition):
		writeError(w, r, 400, "invalid_flux_definition")
	case errors.Is(e, orchestrator.ErrInvalidFlux) || errors.Is(e, flux.ErrNetworkUnavailable):
		writeError(w, r, 400, "flux_not_activatable")
	case errors.Is(e, orchestrator.ErrActivation):
		if rec.Revision == 0 {
			writeError(w, r, 503, "orchestrator_unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(202)
		writeJSON(w, map[string]any{"record": safeFlux(rec), "activation": "failed"})
	default:
		h.storeError(w, r, e, action, actor(r).UserID)
	}
}

// Only known, validated HTTP settings may be returned; opaque legacy
// settings are still redacted. Never return secret values.
func safeDefinition(d flux.Definition) flux.Definition {
 metadata,err:=flux.DraftSettingsDefinition(d);if err!=nil{d.Settings=nil;return d}
	if s, e := flux.HTTPSettingsFor(metadata); e == nil {
		d.Settings, _ = json.Marshal(s)
	} else if s, e := flux.DirectSettingsFor(metadata); e == nil {
		d.Settings, _ = json.Marshal(s)
	} else if s, e := flux.CDNSettingsFor(metadata); e == nil {
		d.Settings, _ = json.Marshal(s)
	} else if s,e:=flux.NetworkSettingsFor(metadata);e==nil {
 d.Settings,_=json.Marshal(s)
 } else if s, e := flux.FileSettingsFor(metadata); e == nil {
		d.Settings, _ = json.Marshal(s)
	} else {
		d.Settings = nil
	}
	return d
}
func safeFlux(r store.FluxRecord) store.FluxRecord {
	r.Definition = safeDefinition(r.Definition)
	return r
}
func safeDraft(r store.ManagedDraft) store.ManagedDraft {
	r.Definition = safeDefinition(r.Definition)
	return r
}
func validManagedDefinition(d flux.Definition) bool {
	if d.Validate() != nil || len(d.Name) > 128 || len(d.ResourceRefs) > 64 {
		return false
	}
	if flux.ValidateManagedSettings(d) != nil {
		return false
	}
	for _, ref := range d.ResourceRefs {
		if !vault.ValidID(ref) {
			return false
		}
	}
	for _, ref := range []string{d.PolicyRef, d.RequestPipeline, d.ResponsePipeline} {
		if ref != "" && !vault.ValidID(ref) {
			return false
		}
	}
	return true
}
func (h *HumanAuth) fluxGet(w http.ResponseWriter, r *http.Request) {
	rec, e := h.db.Flux(r.Context(), r.PathValue("id"))
	if e != nil {
		h.fluxError(w, r, e, "flux.read", rec)
		return
	}
	writeJSON(w, safeFlux(rec))
}
func (h *HumanAuth) fluxHistory(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	var cursor uint64
	if after != "" {
		v, e := strconv.ParseUint(after, 10, 63)
		if e != nil {
			writeError(w, r, 400, "invalid_cursor")
			return
		}
		cursor = v
	}
	out, e := h.db.HistoryPage(r.Context(), r.PathValue("id"), cursor, limit)
	if e != nil {
		h.fluxError(w, r, e, "flux.history", store.FluxRecord{})
		return
	}
	next := ""
	if len(out) == limit {
		next = strconv.FormatUint(out[len(out)-1].Revision, 10)
	}
	for i := range out {
		out[i] = safeFlux(out[i])
	}
	writeJSON(w, map[string]any{"items": out, "next_cursor": next})
}
func (h *HumanAuth) draftList(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	out, e := h.db.ListDrafts(r.Context(), after, limit)
	if e != nil {
		h.fluxError(w, r, e, "flux.draft.list", store.FluxRecord{})
		return
	}
	next := ""
	if len(out) == limit {
		next = out[len(out)-1].Definition.ID
	}
	for i := range out {
		out[i] = safeDraft(out[i])
	}
	writeJSON(w, map[string]any{"items": out, "next_cursor": next})
}
func (h *HumanAuth) draftGet(w http.ResponseWriter, r *http.Request) {
	out, e := h.db.ManagedDraft(r.Context(), r.PathValue("id"))
	if e != nil {
		h.fluxError(w, r, e, "flux.draft.read", store.FluxRecord{})
		return
	}
	writeJSON(w, safeDraft(out))
}
func (h *HumanAuth) draftPut(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var body struct {
		Definition    flux.Definition `json:"definition"`
		BaseRevision  *uint64         `json:"base_revision"`
		ExpectedToken string          `json:"expected_token"`
	}
	if s, c := DecodeJSON(w, r, &body); s != 0 {
		writeError(w, r, s, c)
		return
	}
	if body.BaseRevision == nil || body.Definition.ID != r.PathValue("id") || !validManagedDefinition(body.Definition) || len(body.ExpectedToken) > 64 {
		writeError(w, r, 400, "invalid_flux_definition")
		return
	}
	out, e := h.orchestrator.SaveManagedDraft(r.Context(), actor(r), body.Definition, *body.BaseRevision, body.ExpectedToken, h.now())
	if e != nil {
		h.fluxError(w, r, e, "flux.draft.save", store.FluxRecord{})
		return
	}
	writeJSON(w, safeDraft(out))
}
func readDraftToken(w http.ResponseWriter, r *http.Request) (string, bool) {
	var body struct {
		Token string `json:"token"`
	}
	if s, c := DecodeJSON(w, r, &body); s != 0 {
		writeError(w, r, s, c)
		return "", false
	}
	if len(body.Token) != 64 {
		writeError(w, r, 400, "invalid_draft_token")
		return "", false
	}
	return body.Token, true
}
func (h *HumanAuth) draftDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	token := r.Header.Get("If-Match")
	if len(token) != 64 {
		writeError(w, r, 400, "invalid_draft_token")
		return
	}
	if e := h.orchestrator.DeleteManagedDraft(r.Context(), actor(r), r.PathValue("id"), token, h.now()); e != nil {
		h.fluxError(w, r, e, "flux.draft.delete", store.FluxRecord{})
		return
	}
	w.WriteHeader(204)
}
func (h *HumanAuth) draftValidate(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	token, ok := readDraftToken(w, r)
	if !ok {
		return
	}
	d, e := h.db.ManagedDraft(r.Context(), r.PathValue("id"))
	if e != nil {
		h.fluxError(w, r, e, "flux.draft.validate", store.FluxRecord{})
		return
	}
	if d.Token != token {
		writeError(w, r, 409, "revision_conflict")
		return
	}
 if flux.IsNetworkType(d.Definition.Type){
  pins,err:=h.db.ValidateNetworkConfiguration(r.Context(),d.Definition)
  code:="capability_unavailable";available:=false
  if err!=nil{code="invalid_flux_definition"}else if (d.Definition.Type==flux.TCPProxyType||d.Definition.Type==flux.UDPProxyType){candidate:=d.Definition;candidate.Enabled=true;available=h.orchestrator.ValidateManaged(r.Context(),candidate)==nil;if available{code="configuration_valid"}}
  writeJSON(w,map[string]any{"valid":available,"configuration_valid":err==nil,"activatable":available,"code":code,"network_tested":false,"execution_available":available,"pins":pins});return
 }
 if flux.IsWorkerRuntime(d.Definition.Runtime){
  e=h.db.ValidateWorkerDraft(r.Context(),d.Definition,h.now())
  code:="runtime_unavailable";available:=false;if e!=nil{code="invalid_flux_definition"}else{candidate:=d.Definition;candidate.Enabled=true;available=h.orchestrator.ValidateManaged(r.Context(),candidate)==nil;if available{code="configuration_valid"}}
  _, staticErr:=flux.WorkerStaticSettings(d.Definition)
 writeJSON(w,map[string]any{"valid":available,"configuration_valid":e==nil,"activatable":available,"code":code,"network_tested":false,"storage_tested":false,"execution_available":h.orchestrator.WorkerExecutionAvailable(),"supported_execution":staticErr==nil,"runtime":d.Definition.Runtime,"worker_group":d.Definition.WorkerGroup,"worker_group_revision":d.Definition.WorkerGroupRevision})
  return
 }
	if flux.IsFileServiceType(d.Definition.Type) {
		p, err := h.db.ValidateFileConfiguration(r.Context(), d.Definition)
		code := "invalid_flux_definition"
		available:=false
		if err==nil {
			code="capability_unavailable"
			candidate:=d.Definition;candidate.Enabled=true
 available=h.orchestrator.ValidateManaged(r.Context(),candidate)==nil
 if available{code="configuration_valid"}
		}
		writeJSON(w, map[string]any{"valid": available, "configuration_valid": err == nil, "activatable": available, "code": code, "storage_tested": false, "network_tested": false, "share_revision": p.ShareRevision, "storage_revision": p.StorageRevision})
		return
	}
	if d.Definition.Type == flux.CDNType {
		if h.db.ValidateCDNConfiguration(r.Context(), d.Definition, h.now()) == nil {
			p, err := h.orchestrator.PrepareCDNDraft(r.Context(), d.Definition)
			available := err == nil
			code := "capability_unavailable"
			if available {
				code = "configuration_valid"
			}
			revisions := map[string]int64{}
			for _, src := range p.Sources {
				revisions[src.ID] = src.Revision
			}
			writeJSON(w, map[string]any{"valid": available, "configuration_valid": true, "activatable": available, "code": code, "storage_tested": false, "network_tested": false, "storage_revision": p.StorageRevision, "source_revisions": revisions, "cache_revision": p.CacheRevision})
			return
		}
		writeJSON(w, map[string]any{"valid": false, "configuration_valid": false, "activatable": false, "code": "invalid_flux_definition", "storage_tested": false, "network_tested": false})
		return
	}
	if flux.IsHTTPType(d.Definition.Type) {
		if p, err := h.orchestrator.PrepareHTTPDraft(r.Context(), d.Definition); err == nil {
			available := h.orchestrator.ValidateManaged(r.Context(), d.Definition) == nil
			code := "capability_unavailable"
			if available {
				code = "configuration_valid"
			}
			writeJSON(w, map[string]any{"valid": available, "configuration_valid": true, "activatable": available, "code": code, "upstream_revision": p.UpstreamRevision, "network_tested": false})
			return
		}
		writeJSON(w, map[string]any{"valid": false, "configuration_valid": false, "activatable": false, "code": "flux_not_activatable", "network_tested": false})
		return
	}
	if e = h.orchestrator.ValidateManaged(r.Context(), d.Definition); e != nil {
		writeJSON(w, map[string]any{"valid": false, "code": "flux_not_activatable"})
		return
	}
	writeJSON(w, map[string]any{"valid": true})
}
func (h *HumanAuth) draftActivate(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	token, ok := readDraftToken(w, r)
	if !ok {
		return
	}
	rec, e := h.orchestrator.ActivateManagedDraft(r.Context(), actor(r), r.PathValue("id"), token, h.now())
	h.fluxMutationResult(w, r, rec, e, "flux.activate")
}
func (h *HumanAuth) fluxEnable(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var b struct {
		Enabled          *bool  `json:"enabled"`
		ExpectedRevision uint64 `json:"expected_revision"`
	}
	if s, c := DecodeJSON(w, r, &b); s != 0 {
		writeError(w, r, s, c)
		return
	}
	if b.Enabled == nil || b.ExpectedRevision == 0 {
		writeError(w, r, 400, "invalid_revision")
		return
	}
	rec, e := h.orchestrator.SetEnabledManaged(r.Context(), actor(r), r.PathValue("id"), *b.Enabled, b.ExpectedRevision, h.now())
	h.fluxMutationResult(w, r, rec, e, "flux.enabled")
}
func (h *HumanAuth) fluxRollback(w http.ResponseWriter, r *http.Request) {
	if !csrf(w, r) {
		return
	}
	var b struct {
		TargetRevision   uint64 `json:"target_revision"`
		ExpectedRevision uint64 `json:"expected_revision"`
	}
	if s, c := DecodeJSON(w, r, &b); s != 0 {
		writeError(w, r, s, c)
		return
	}
	if b.TargetRevision == 0 || b.ExpectedRevision == 0 || b.TargetRevision >= 1<<63 || b.ExpectedRevision >= 1<<63 {
		writeError(w, r, 400, "invalid_revision")
		return
	}
	rec, e := h.orchestrator.RollbackManaged(r.Context(), actor(r), r.PathValue("id"), b.TargetRevision, b.ExpectedRevision, h.now())
	h.fluxMutationResult(w, r, rec, e, "flux.rollback")
}
func (h *HumanAuth) fluxMutationResult(w http.ResponseWriter, r *http.Request, rec store.FluxRecord, e error, action string) {
	if e != nil {
		h.fluxError(w, r, e, action, rec)
		return
	}
	writeJSON(w, map[string]any{"record": safeFlux(rec), "activation": "applied"})
}

func (h *HumanAuth) fluxHTTPMetrics(w http.ResponseWriter, r *http.Request) {
	rec, e := h.db.Flux(r.Context(), r.PathValue("id"))
	if e != nil {
		h.fluxError(w, r, e, "flux.metrics", rec)
		return
	}
	if !flux.IsHTTPType(rec.Definition.Type) && !flux.IsDirectType(rec.Definition.Type) && rec.Definition.Type != flux.CDNType {
		writeError(w, r, 400, "not_http_flux")
		return
	}
	view := h.orchestrator.HTTPMetrics(rec.Definition.ID)
	writeJSON(w, map[string]any{"id": rec.Definition.ID, "type": rec.Definition.Type, "desired_revision": rec.Revision, "metrics": view})
}
