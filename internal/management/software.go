package management

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

type softwareDefinition interface {
	software.Registry | software.Definition
	Validate() error
}

func softwareRecordID[T softwareDefinition](d T) string {
	switch v := any(d).(type) {
	case software.Registry:
		return v.ID
	case software.Definition:
		return v.ID
	}
	return ""
}
func (h *HumanAuth) softwareError(w http.ResponseWriter, r *http.Request, e error, action string) {
	switch {
	case errors.Is(e, software.ErrInvalid):
		writeError(w, r, 400, "invalid_software_configuration")
	case errors.Is(e, software.ErrBusy):
		writeError(w, r, 429, "software_discovery_busy")
	case errors.Is(e, software.ErrNoRelease):
		writeError(w, r, 404, "software_release_not_found")
	case errors.Is(e, software.ErrLimit):
		writeError(w, r, 409, "software_discovery_limit")
	case errors.Is(e, software.ErrProvider), errors.Is(e, context.DeadlineExceeded):
		writeError(w, r, 502, "software_provider_unavailable")
	case errors.Is(e, store.ErrConflict):
		writeError(w, r, 409, "revision_conflict")
	default:
		h.storeError(w, r, e, action, actor(r).UserID)
	}
}
func registerSoftwareMetadata[T softwareDefinition](h *HumanAuth, mux *http.ServeMux, protect protectFunc, root string,
	list func(context.Context, string, int) ([]store.SoftwareRecord[T], error),
	get func(context.Context, string, uint64) (store.SoftwareRecord[T], error),
	put func(context.Context, store.SessionActor, T, uint64, time.Time) (store.SoftwareRecord[T], error)) {
	mux.HandleFunc("GET "+root, protect(security.SoftwareRead, func(w http.ResponseWriter, r *http.Request) {
		limit, after, ok := page(w, r)
		if !ok {
			return
		}
		rows, e := list(r.Context(), after, limit)
		if e != nil {
			h.softwareError(w, r, e, "software.list")
			return
		}
		next := ""
		if len(rows) == limit {
			next = softwareRecordID(rows[len(rows)-1].Definition)
		}
		writeJSON(w, map[string]any{"items": rows, "next_cursor": next, "execution_available": false})
	}))
	read := func(w http.ResponseWriter, r *http.Request) {
		var rev uint64
		if raw := r.PathValue("revision"); raw != "" {
			var e error
			rev, e = strconv.ParseUint(raw, 10, 63)
			if e != nil || rev == 0 {
				writeError(w, r, 400, "invalid_revision")
				return
			}
		}
		out, e := get(r.Context(), r.PathValue("id"), rev)
		if e != nil {
			h.softwareError(w, r, e, "software.get")
			return
		}
		writeJSON(w, out)
	}
	mux.HandleFunc("GET "+root+"/{id}", protect(security.SoftwareRead, read))
	mux.HandleFunc("GET "+root+"/{id}/revisions/{revision}", protect(security.SoftwareRead, read))
	mux.HandleFunc("PUT "+root+"/{id}", protect(security.SoftwareRegistryWrite, func(w http.ResponseWriter, r *http.Request) {
		if !csrf(w, r) {
			return
		}
		var body struct {
			Definition       T       `json:"definition"`
			ExpectedRevision *uint64 `json:"expected_revision"`
		}
		if status, code := DecodeJSON(w, r, &body); status != 0 {
			writeError(w, r, status, code)
			return
		}
		if body.ExpectedRevision == nil || softwareRecordID(body.Definition) != r.PathValue("id") || body.Definition.Validate() != nil {
			writeError(w, r, 400, "invalid_software_configuration")
			return
		}
		out, e := put(r.Context(), actor(r), body.Definition, *body.ExpectedRevision, h.now())
		if e != nil {
			h.softwareError(w, r, e, "software.put")
			return
		}
		writeJSON(w, out)
	}))
}
func (h *HumanAuth) registerSoftware(mux *http.ServeMux, protect protectFunc) {
	const root = "/management/v1/software"
	registerSoftwareMetadata(h, mux, protect, root+"/registries", h.db.ListSoftwareRegistries, h.db.SoftwareRegistry, h.db.PutSoftwareRegistry)
	registerSoftwareMetadata(h, mux, protect, root+"/definitions", h.db.ListSoftwareDefinitions, h.db.SoftwareDefinition, h.db.PutSoftwareDefinition)
	h.registerSoftwareDiscovery(mux, protect, root+"/definitions/{id}")
 h.registerSoftwareAcquisition(mux,protect,root+"/acquisitions")
 h.registerSoftwareDistribution(mux,protect,root)
 h.registerSoftwareDeployment(mux,protect,root)
	mux.HandleFunc("PUT "+root+"/registries/{id}/credential-grant", protect(security.SoftwareTrustWrite, func(w http.ResponseWriter, r *http.Request) {
		if !csrf(w, r) {
			return
		}
		var b struct {
			Revision uint64 `json:"registry_revision"`
			Allow    *bool  `json:"allow"`
		}
		if status, code := DecodeJSON(w, r, &b); status != 0 {
			writeError(w, r, status, code)
			return
		}
		if b.Revision == 0 || b.Allow == nil {
			writeError(w, r, 400, "invalid_software_configuration")
			return
		}
		if e := h.db.SetSoftwareCredentialGrant(r.Context(), actor(r), r.PathValue("id"), b.Revision, *b.Allow, h.now()); e != nil {
			h.softwareError(w, r, e, "software.credential")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}
