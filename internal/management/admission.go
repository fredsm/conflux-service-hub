package management

import (
	"github.com/fredsm/conflux-service-hub/internal/reliability"
	"net/http"
)

// LimitRequests is the daemon's separate management admission boundary.
// The updater listener never shares these slots.
func (h *HumanAuth) LimitRequests(next http.Handler, gate *reliability.Gate) http.Handler {
	h.admission = gate
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !gate.Enter() {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Retry-After", "1")
			writeError(w, r, http.StatusServiceUnavailable, "overloaded")
			return
		}
		defer gate.Leave()
		next.ServeHTTP(w, r)
	})
}
