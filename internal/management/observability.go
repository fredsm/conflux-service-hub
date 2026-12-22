package management

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/dataplane"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/netbudget"
	"github.com/fredsm/conflux-service-hub/internal/observability"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/reliability"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/transfer"
	"net/http"
	"time"
)

type serviceCounts struct {
	Total    int `json:"total"`
	Enabled  int `json:"enabled"`
	Ready    int `json:"ready"`
	Degraded int `json:"degraded"`
}
type listenerSummary struct {
	Services          serviceCounts              `json:"services"`
	Requests          uint64                     `json:"requests"`
	ActiveRequests    uint64                     `json:"active_requests"`
	Connections       uint64                     `json:"connections"`
	ActiveConnections uint64                     `json:"active_connections"`
	Denied            uint64                     `json:"denied"`
	TCPBytes          uint64                     `json:"tcp_bytes"`
	ForwardBytes      uint64                     `json:"forward_bytes"`
	UDPBytes          uint64                     `json:"udp_bytes"`
	ReconcileAttempts uint64                     `json:"reconcile_attempts"`
	ReconcileErrors   uint64                     `json:"reconcile_errors"`
	Upstream          dataplane.UpstreamCounters `json:"upstream"`
	HTTPAdmission     reliability.Snapshot       `json:"http_admission"`
	Network           netbudget.Snapshot         `json:"network_resources"`
}

func summarizeListeners(d dataplane.Diagnostics) listenerSummary {
	out := listenerSummary{ReconcileAttempts: d.ReconcileAttempts, ReconcileErrors: d.ReconcileErrors, Upstream: d.Upstream, Network: d.NetworkResources, HTTPAdmission: d.HTTPAdmission}
	for _, l := range d.Listeners {
		out.Services.Total++
		if l.DesiredEnabled {
			out.Services.Enabled++
			if l.State == "running" && l.ObservedRevision == l.DesiredRevision {
				out.Services.Ready++
			} else {
				out.Services.Degraded++
			}
		} else if l.State == "running" {
			out.Services.Degraded++
		}
		c := l.Counters
		out.Requests += c.Requests
		out.ActiveRequests += c.ActiveRequests
		out.Connections += c.Connections
		out.ActiveConnections += c.ActiveConnections
		out.Denied += c.AuthenticationDenied + c.PolicyDenied
		out.TCPBytes += c.TCPBytesToDestination + c.TCPBytesToClient
		out.ForwardBytes += c.ForwardBytesToDestination + c.ForwardBytesToClient
		out.UDPBytes += c.UDPBytesToDestination + c.UDPBytesToClient
	}
	return out
}
func summarizeFluxes(views []orchestrator.View) serviceCounts {
	var out serviceCounts
	for _, v := range views {
		out.Total++
		if v.Enabled {
			out.Enabled++
			if !v.ReconcileFailed && v.Observed.State == flux.Running && v.Observed.Revision == v.DesiredRevision {
				out.Ready++
			} else {
				out.Degraded++
			}
		} else if v.Observed.State == flux.Running {
			out.Degraded++
		}
	}
	return out
}

type workerSummary struct {
	Configured     bool                                `json:"configured"`
	Available      bool                                `json:"available"`
	ReconcileBusy  bool                                `json:"reconcile_busy"`
	Processes      int                                 `json:"processes"`
	Ready          int                                 `json:"ready"`
	Failed         int                                 `json:"failed"`
	PendingRetries int                                 `json:"pending_retries"`
	Dispatch       orchestrator.WorkerDispatchCounters `json:"dispatch"`
}
type agentSummary struct {
	Configured  bool `json:"configured"`
	Total       int  `json:"total"`
	Online      int  `json:"online"`
	Disabled    int  `json:"disabled"`
	Unavailable int  `json:"unavailable"`
}
type processingSummary struct {
	ReservedBytes int `json:"reserved_bytes"`
	LimitBytes    int `json:"limit_bytes"`
}
type platformSnapshot struct {
	SampledAt           time.Time                       `json:"sampled_at"`
	ManagementAdmission *reliability.Snapshot           `json:"management_admission,omitempty"`
	Health              string                          `json:"health"`
	Components          map[string]string               `json:"components"`
	Process             observability.Process           `json:"process"`
	StateDisk           *store.DiskPressure             `json:"state_disk,omitempty"`
	DatabaseLayout *store.DatabaseLayout `json:"database_layout,omitempty"`
 Database            store.DatabaseMetrics           `json:"database"`
	Fluxes              *serviceCounts                  `json:"fluxes,omitempty"`
	EmbeddedHTTP        *runtime.HTTPSummary            `json:"embedded_http,omitempty"`
	Listeners           *listenerSummary                `json:"listeners,omitempty"`
	Workers             *workerSummary                  `json:"workers,omitempty"`
	Agents              *agentSummary                   `json:"agents,omitempty"`
	Transfers           *transfer.RuntimeStatus         `json:"transfers,omitempty"`
	Processing          *processingSummary              `json:"processing,omitempty"`
	Software            *store.AcquisitionRuntimeStatus `json:"software,omitempty"`
}

func overallHealth(states map[string]string) string {
	result := "ready"
	for _, state := range states {
		if state == "unavailable" {
			return "unavailable"
		}
		if state == "degraded" {
			result = "degraded"
		}
		if state == "unknown" && result == "ready" {
			result = "unknown"
		}
	}
	return result
}
func countHealth(c serviceCounts) string {
	if c.Degraded > 0 {
		return "degraded"
	}
	return "ready"
}

// AttachProcessingBudget is called only during startup before serving.
func (h *HumanAuth) AttachProcessingBudget(reserved func() int, limit int) {
	h.processingReserved = reserved
	h.processingLimit = limit
}

func (h *HumanAuth) registerObservability(mux *http.ServeMux, protect protectFunc, health func(context.Context) error) {
	// Human sessions only; machine management scopes are not widened.
	mux.HandleFunc("GET /management/v1/observability", protect(security.SystemRead, func(w http.ResponseWriter, r *http.Request) {
		// Bound database work, and skip locks held by long reconciliation.
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		out := h.platformSnapshot(ctx, health)
		writeJSON(w, out)
	}))
}
func (h *HumanAuth) platformSnapshot(ctx context.Context, health func(context.Context) error) platformSnapshot {
	out := platformSnapshot{SampledAt: time.Now().UTC(), Components: map[string]string{}, Process: h.processSampler.Sample(), Database: h.db.DatabaseMetrics()}
	if h.admission != nil {
		v := h.admission.Snapshot()
		out.ManagementAdmission = &v
	}
	s := out.Components
 if layout,e:=h.db.DatabaseLayout(ctx);e==nil{out.DatabaseLayout=&layout}
	if disk, ok := h.db.StateDisk(); ok {
		out.StateDisk = &disk
		s["state_disk"] = "ready"
		if disk.Low {
			s["state_disk"] = "degraded"
		}
	}
	s["core"] = "unknown"
	if health != nil {
		if health(ctx) == nil {
			s["core"] = "ready"
		} else {
			s["core"] = "unavailable"
		}
	}
	s["fluxes"], s["embedded_http"], s["workers"] = "unknown", "unknown", "unknown"
	if h.orchestrator != nil {
		views, ok, err := h.orchestrator.TryList(ctx)
		if ok && err == nil {
			v := summarizeFluxes(views)
			out.Fluxes = &v
			s["fluxes"] = countHealth(v)
		}
		if m, ok := h.orchestrator.TryHTTPSummary(); ok {
			out.EmbeddedHTTP = &m
			s["embedded_http"] = "ready"
		}
		d := h.orchestrator.WorkerStatus()
		w := workerSummary{Configured: d.SupervisorConfigured, Available: d.ExecutionAvailable, ReconcileBusy: d.ReconcileBusy, Processes: len(d.Workers), PendingRetries: len(d.Retries), Dispatch: d.Dispatch}
		for _, r := range d.Workers {
			switch r.State {
			case "ready":
				w.Ready++
			case "failed":
				w.Failed++
			}
		}
		out.Workers = &w
		switch {
		case !w.Configured:
			s["workers"] = "disabled"
		case !w.Available || w.Failed > 0 || w.PendingRetries > 0:
			s["workers"] = "degraded"
		case w.ReconcileBusy:
			s["workers"] = "unknown"
		default:
			s["workers"] = "ready"
		}
	}
	s["listeners"] = "unknown"
	if h.plane != nil {
		if d, ok := h.plane.TryDiagnostics(); ok {
			v := summarizeListeners(d)
			out.Listeners = &v
			s["listeners"] = countHealth(v.Services)
			if d.LastReconcileAttempt == nil {
				s["listeners"] = "unknown"
			} else if d.LastReconcileSuccess == nil || d.LastReconcileAttempt.After(*d.LastReconcileSuccess) {
				s["listeners"] = "degraded"
			}
		}
	}
	s["agents"] = "unknown"
	if rows, err := h.db.RemoteAgentStatuses(ctx, h.remoteAgentSince, h.now()); err == nil {
		a := agentSummary{Configured: !h.remoteAgentSince.IsZero(), Total: len(rows)}
		for _, r := range rows {
			switch r.State {
			case "online":
				a.Online++
			case "disabled":
				a.Disabled++
			default:
				a.Unavailable++
			}
		}
		out.Agents = &a
		switch {
		case !a.Configured:
			s["agents"] = "disabled"
		case a.Unavailable > 0:
			s["agents"] = "degraded"
		default:
			s["agents"] = "ready"
		}
	}
	s["transfers"] = "disabled"
	if h.transfers != nil {
		v := h.transfers.RuntimeStatus()
		out.Transfers = &v
		if !v.Enabled {
			s["transfers"] = "degraded"
		} else {
			s["transfers"] = "ready"
		}
	}
	s["processing"] = "unknown"
	if h.processingReserved != nil {
		out.Processing = &processingSummary{h.processingReserved(), h.processingLimit}
		s["processing"] = "ready"
	}
	s["software"] = "disabled"
	if h.softwareAcquisition != nil {
		v := h.softwareAcquisition.SoftwareRuntimeStatus()
		out.Software = &v
		if !v.Available || v.RecoveryRequired {
			s["software"] = "degraded"
		} else if v.Busy && !v.ActiveRemoteJob {
			s["software"] = "unknown"
		} else {
			s["software"] = "ready"
		}
	}
	out.Health = overallHealth(s)
	return out
}
