package management

import (
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (h *HumanAuth) registerSoftwareDistribution(mux *http.ServeMux, protect protectFunc, root string) {
	read := func(fn http.HandlerFunc) http.HandlerFunc { return protect(security.SoftwareRead, fn) }
	mutate := func(fn http.HandlerFunc) http.HandlerFunc {
		return protect(security.SoftwarePublish, func(w http.ResponseWriter, r *http.Request) {
			if !csrf(w, r) {
				return
			}
			if h.softwareAcquisition == nil {
				writeError(w, r, 503, "software_repository_unavailable")
				return
			}
			fn(w, r)
		})
	}
	mux.HandleFunc("GET "+root+"/artifacts", read(func(w http.ResponseWriter, r *http.Request) {
		limit, after, ok := page(w, r)
		if !ok {
			return
		}
		items, e := h.db.ListSoftwareArtifacts(r.Context(), after, limit)
		if e != nil {
			h.softwareError(w, r, e, "software.artifact.list")
			return
		}
		next := ""
		if len(items) == limit {
			next = items[len(items)-1].Digest
		}
		writeJSON(w, map[string]any{"items": items, "next_cursor": next})
	}))
	mux.HandleFunc("GET "+root+"/publications", read(func(w http.ResponseWriter, r *http.Request) {
		limit, after, ok := page(w, r)
		if !ok {
			return
		}
		items, e := h.db.ListPublications(r.Context(), after, limit)
		if e != nil {
			h.softwareError(w, r, e, "software.publication.list")
			return
		}
		next := ""
		if len(items) == limit {
			next = items[len(items)-1].ID
		}
		writeJSON(w, map[string]any{"items": items, "next_cursor": next, "distribution_available": h.softwareAcquisition != nil})
	}))
	mux.HandleFunc("GET "+root+"/publications/{id}", read(func(w http.ResponseWriter, r *http.Request) {
		p, e := h.db.Publication(r.Context(), r.PathValue("id"))
		if e != nil {
			h.softwareError(w, r, e, "software.publication.get")
			return
		}
		writeJSON(w, p)
	}))
	mux.HandleFunc("PUT "+root+"/publications/{id}", mutate(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Publication software.Publication `json:"publication"`
			Expected    *uint64              `json:"expected_revision"`
		}
		if status, code := DecodeJSON(w, r, &b); status != 0 {
			writeError(w, r, status, code)
			return
		}
		if b.Expected == nil || b.Publication.ID != r.PathValue("id") {
			writeError(w, r, 400, "invalid_publication")
			return
		}
		p, e := h.softwareAcquisition.PutPublication(r.Context(), actor(r), b.Publication, *b.Expected)
		if e != nil {
			h.softwareError(w, r, e, "software.publication.put")
			return
		}
		writeJSON(w, p)
	}))
	mux.HandleFunc("DELETE "+root+"/publications/{id}", mutate(func(w http.ResponseWriter, r *http.Request) {
		rev, e := strconv.ParseUint(r.URL.Query().Get("expected_revision"), 10, 63)
		if e != nil || rev == 0 {
			writeError(w, r, 400, "invalid_revision")
			return
		}
		if e = h.softwareAcquisition.RetirePublication(r.Context(), actor(r), r.PathValue("id"), rev); e != nil {
			h.softwareError(w, r, e, "software.publication.retire")
			return
		}
		w.WriteHeader(204)
	}))
	mux.HandleFunc("GET "+root+"/retention", read(func(w http.ResponseWriter, r *http.Request) {
		p, items, e := h.db.RetentionPreview(r.Context(), h.now())
		if e != nil {
			h.softwareError(w, r, e, "software.retention.preview")
			return
		}
		writeJSON(w, map[string]any{"policy": p, "candidates": items})
	}))
	mux.HandleFunc("PUT "+root+"/retention", mutate(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Policy   software.RetentionPolicy `json:"policy"`
			Expected *uint64                  `json:"expected_revision"`
		}
		if status, code := DecodeJSON(w, r, &b); status != 0 {
			writeError(w, r, status, code)
			return
		}
		if b.Expected == nil {
			writeError(w, r, 400, "invalid_revision")
			return
		}
		p, e := h.softwareAcquisition.PutRetentionPolicy(r.Context(), actor(r), b.Policy, *b.Expected)
		if e != nil {
			h.softwareError(w, r, e, "software.retention.put")
			return
		}
		writeJSON(w, p)
	}))
	mux.HandleFunc("POST "+root+"/retention/detach", mutate(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Release string `json:"release_id"`
			Asset   string `json:"asset_id"`
			Digest  string `json:"digest"`
		}
		if status, code := DecodeJSON(w, r, &b); status != 0 {
			writeError(w, r, status, code)
			return
		}
		if e := h.softwareAcquisition.DetachArtifact(r.Context(), actor(r), b.Release, b.Asset, b.Digest); e != nil {
			h.softwareError(w, r, e, "software.artifact.detach")
			return
		}
		w.WriteHeader(204)
	}))
	mux.HandleFunc("POST "+root+"/retention/prune", mutate(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Revision *uint64  `json:"expected_revision"`
			Digests  []string `json:"digests"`
		}
		if status, code := DecodeJSON(w, r, &b); status != 0 {
			writeError(w, r, status, code)
			return
		}
		if b.Revision == nil {
			writeError(w, r, 400, "invalid_revision")
			return
		}
		if e := h.softwareAcquisition.PruneArtifacts(r.Context(), actor(r), *b.Revision, b.Digests); e != nil {
			h.softwareError(w, r, e, "software.retention.prune")
			return
		}
		w.WriteHeader(204)
	}))
	mux.HandleFunc("GET "+root+"/distribution/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !security.ValidPolicyID(r.PathValue("id")) {
			writeError(w, r, 404, "not_found")
			return
		}
		scope := "software-publication:" + r.PathValue("id")
		// No human fallback: distribution uses an explicitly scoped machine credential.
		deny := func(w http.ResponseWriter, r *http.Request) { writeError(w, r, 401, "authentication_required") }
		h.machineRead(scope, deny, func(w http.ResponseWriter, r *http.Request) {
			if h.softwareAcquisition == nil {
				writeError(w, r, 503, "software_repository_unavailable")
				return
			}
			if len(r.Header.Values("Range")) > 1 || strings.Contains(r.Header.Get("Range"), ",") {
				writeError(w, r, 416, "single_range_required")
				return
			}
			_, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
			hash, ok := security.ClientTokenHash(raw)
			if !ok {
				deny(w, r)
				return
			}
			guard := func() error {
				p, decision, e := h.db.AuthorizeClientToken(r.Context(), hash, security.AccessRequest{Scope: security.Scope{Resource: scope, Action: "read"}, Method: r.Method}, h.now())
				if e != nil {
					return e
				}
				if !p.Valid() || p.Kind != security.Client || !decision.Allowed {
					return store.ErrDenied
				}
				return nil
			}
			// Bound slow responses without removing the normal management deadline elsewhere.
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(4 * time.Minute))
			d, e := h.softwareAcquisition.OpenDownload(r.Context(), r.PathValue("id"), guard)
			if e != nil {
				writeError(w, r, 404, "artifact_unavailable")
				return
			}
			defer d.Close()
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", "attachment; filename="+d.Artifact.Digest)
			w.Header().Set("ETag", "\"sha256-"+d.Artifact.Digest+"\"")
			http.ServeContent(w, r, d.Artifact.Digest, time.Time{}, d)
		})(w, r)
	})
}
