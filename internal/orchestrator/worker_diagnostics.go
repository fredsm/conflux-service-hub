package orchestrator

import (
	"sort"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/workeripc"
	"github.com/fredsm/conflux-service-hub/internal/workerproc"
)

// The management projection contains only identifiers, exact revisions,
// bounded process status and counters. No worker snapshots, IPC endpoints,
// tickets, executable paths, environment or arbitrary error text.
type WorkerProcessView struct {
	Plan      workeripc.Plan `json:"plan"`
	State     string         `json:"state"`
	PID       int            `json:"pid,omitempty"`
	Code      string         `json:"code"`
	StartedAt time.Time      `json:"started_at"`
	EndedAt   *time.Time     `json:"ended_at,omitempty"`
}
type WorkerRetryView struct {
	Plan         workeripc.Plan `json:"plan"`
	RetryAt      time.Time      `json:"retry_at"`
	DelaySeconds int64          `json:"delay_seconds"`
}
type WorkerDispatchCounters struct {
	Attempts  uint64 `json:"attempts"`
	Active    uint64 `json:"active"`
	Completed uint64 `json:"completed"`
	Failed    uint64 `json:"failed"`
	Aborted   uint64 `json:"aborted"`
}
type WorkerDiagnostics struct {
	SampledAt              time.Time              `json:"sampled_at"`
	SupervisorConfigured   bool                   `json:"supervisor_configured"`
	ExecutionAvailable     bool                   `json:"execution_available"`
	ReconcileBusy          bool                   `json:"reconcile_busy"`
	ReconcileAttempts      uint64                 `json:"reconcile_attempts"`
	ReconcileErrors        uint64                 `json:"reconcile_errors"`
	LastReconcileAttempt   *time.Time             `json:"last_reconcile_attempt,omitempty"`
	LastReconcileSuccess   *time.Time             `json:"last_reconcile_success,omitempty"`
	MaxProcesses           int                    `json:"max_processes"`
	ResourceLimitsEnforced bool                   `json:"resource_limits_enforced"`
	Workers                []WorkerProcessView    `json:"workers"`
	Retries                []WorkerRetryView      `json:"retries"`
	Dispatch               WorkerDispatchCounters `json:"dispatch"`
}

func workerStatusCode(w workerproc.Status) string {
	switch w.State {
	case workerproc.Starting:
		return "starting"
	case workerproc.Ready:
		return "ready"
	case workerproc.Stopping:
		return "stopping"
	case workerproc.Stopped:
		if w.Detail == "forced_stop" {
			return "forced_stop"
		}
		return "stopped"
	case workerproc.Failed:
		switch w.Detail {
		case "launch_denied", "dispatch_directory_failed", "dispatch_path_too_long", "pipe_failed", "launch_failed", "launch_cancelled", "ticket_denied", "bootstrap_failed", "registration_failed", "unexpected_exit", "unsupported_platform":
			return w.Detail
		}
		return "process_failed"
	default:
		return "unavailable"
	}
}
func workerObservedTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// WorkerStatus samples process-local state; it never launches a worker or
// blocks on a potentially long reconciliation pass. A busy sample marks
// reconciliation counters and retry fences as not sampled.
func (m *Manager) WorkerStatus() WorkerDiagnostics {
	d := WorkerDiagnostics{SampledAt: time.Now().UTC(), MaxProcesses: workerproc.MaxProcesses, Workers: []WorkerProcessView{}, Retries: []WorkerRetryView{}}
	c := m.workers.Load()
	if c == nil {
		return d
	}
	d.SupervisorConfigured = true
	d.ExecutionAvailable = c.supervisor.Available()
	d.Dispatch = WorkerDispatchCounters{Attempts: c.dispatchAttempts.Load(), Active: c.dispatchActive.Load(), Completed: c.dispatchCompleted.Load(), Failed: c.dispatchFailed.Load(), Aborted: c.dispatchAborted.Load()}
	locked := m.mu.TryLock()
	if locked {
		defer m.mu.Unlock()
	} else {
		d.ReconcileBusy = true
	}
	states := c.supervisor.List()
	for _, w := range states {
		p := WorkerProcessView{Plan: w.Plan, State: w.State, Code: workerStatusCode(w), StartedAt: w.StartedAt, EndedAt: workerObservedTime(w.EndedAt)}
		if w.State == workerproc.Starting || w.State == workerproc.Ready || w.State == workerproc.Stopping {
			p.PID = w.PID
		}
		d.Workers = append(d.Workers, p)
	}
	if !locked {
		return d
	}
	d.ReconcileAttempts = c.attempts
	d.ReconcileErrors = c.errors
	d.LastReconcileAttempt = workerObservedTime(c.lastAttempt)
	d.LastReconcileSuccess = workerObservedTime(c.lastSuccess)
	for id, r := range c.retry {
		healthy := false
		for _, w := range states {
			if w.Plan.WorkerID == id && w.State == workerproc.Ready && r.plan.Matches(w.Plan) {
				healthy = true
				break
			}
		}
		if !healthy {
			d.Retries = append(d.Retries, WorkerRetryView{Plan: r.plan.Clone(), RetryAt: r.next, DelaySeconds: int64(r.delay / time.Second)})
		}
	}
	sort.Slice(d.Retries, func(i, j int) bool { return d.Retries[i].Plan.WorkerID < d.Retries[j].Plan.WorkerID })
	return d
}
