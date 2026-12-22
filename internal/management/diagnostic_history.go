package management

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

// These human-session-only endpoints do not widen legacy machine scopes.
// Export returns exactly the same bounded typed page as the JSON endpoint.
func registerDiagnosticHistory(mux *http.ServeMux, protect protectFunc, journals []*diagnostics.Journal) {
	for _, route := range []string{"/management/v1/diagnostics/history", "/management/v1/diagnostics/export"} {
		mux.HandleFunc("GET "+route, protect(security.EventsRead, func(w http.ResponseWriter, r *http.Request) {
			if len(journals) == 0 || journals[0] == nil {
				writeError(w, r, 503, "events_unavailable")
				return
			}
			if len(r.URL.RawQuery) > 1024 {
				writeError(w, r, 400, "invalid_diagnostic_filter")
				return
			}
			q, e := url.ParseQuery(r.URL.RawQuery)
			f, kind, ok := diagnosticFilter(q)
			if e != nil || !ok {
				writeError(w, r, 400, "invalid_diagnostic_filter")
				return
			}
			if route == "/management/v1/diagnostics/export" {
				w.Header().Set("Content-Disposition", `attachment; filename="conflux-diagnostics.json"`)
			}
			if kind == "trace" {
				writeJSON(w, journals[0].FilterTraces(f))
				return
			}
			writeJSON(w, journals[0].FilterEvents(f))
		}))
	}
}
func diagnosticFilter(q url.Values) (diagnostics.Filter, string, bool) {
	f := diagnostics.Filter{Limit: 100}
	bad := func() (diagnostics.Filter, string, bool) { return diagnostics.Filter{}, "", false }
	kind := q.Get("kind")
	if kind == "" {
		kind = "events"
	}
	if kind != "events" && kind != "trace" {
		return bad()
	}
	for k, vs := range q {
		if len(vs) != 1 || vs[0] == "" || len(vs[0]) > 64 {
			return bad()
		}
		v := vs[0]
		switch k {
		case "kind":
		case "limit":
			n, e := strconv.Atoi(v)
			if e != nil || n < 1 || n > 1000 || strconv.Itoa(n) != v {
				return bad()
			}
			f.Limit = n
		case "after":
			n, e := strconv.ParseUint(v, 10, 64)
			if e != nil || strconv.FormatUint(n, 10) != v {
				return bad()
			}
			f.After = n
		case "flux_id":
			if !security.ValidPolicyID(v) {
				return bad()
			}
			f.FluxID = v
		case "component":
			if kind != "events" || (v != "core" && v != "orchestrator" && v != "dataplane") {
				return bad()
			}
			f.Component = v
		case "action":
			if kind == "trace" {
				switch v {
				case "listener", "dispatch", "http", "pipeline":
				default:
					return bad()
				}
			} else {
				switch v {
				case "apply", "ready", "stopped", "transfer.cleanup", "trace.config", "maintenance.checkpoint", "validate", "restore", "close", "blueprint.apply", "blueprint.reconcile", "blueprint.recover", "cache.purge", "worker.start", "worker.dispatch", "embedded.retry", "reconcile", "owner.exit":
				default:
					return bad()
				}
			}
			f.Action = v
		case "success":
			if kind != "events" || (v != "true" && v != "false") {
				return bad()
			}
			b := v == "true"
			f.Success = &b
		case "request_id":
			if kind != "trace" || len(v) != 32 || strings.Trim(v, "0123456789abcdef") != "" {
				return bad()
			}
			f.RequestID = v
		case "outcome":
			if kind != "trace" {
				return bad()
			}
			switch v {
			case "completed", "rejected", "aborted", "dispatched", "unavailable", "skipped", "failed":
			default:
				return bad()
			}
			f.Outcome = v
		default:
			return bad()
		}
	}
	return f, kind, true
}
