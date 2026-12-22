# Stage 13M–13O — Reliability and resilience

Schema remains **26**. The native systemd unit and independent updater remain
unchanged. Neither runtime placement nor listener opt-ins are widened.

## 13M: shared shutdown deadline

Core starts a single 25-second shutdown budget on signal or server exit,
leaving five seconds within the native unit's 30-second stop timeout.
Management admission is sealed, service listener shutdown and HTTP server
shutdown run concurrently, and periodic reconciliation and transfer sweeps
are cancelled. Existing admitted work drains before worker/broker and embedded
runtime termination. TCP retains its existing short grace interval; UDP
cancels immediately. HTTP servers force-close sockets when their deadline
expires. Context-aware mutex acquisition and completion waits avoid indefinite
waiting behind reconciliation. Acquisition shutdown is a single repeatable
wait on its finalizer; the remote job is cancelled and active downloads
release before the repository closes.

CloseContext uses the same absolute deadline, not a new timeout per subsystem.
A timed-out close is retryable where the caller remains alive. Do not return
success or close SQLite under an unconfirmed component or handler. On daemon
drain failure the process returns an error and exits; systemd remains the
fallback for noncooperative handlers, blocking syscalls or unreaped children.
A hard deadline is not an assertion that all kernel I/O is interruptible.
Existing durable upload and acquisition recovery rules are unchanged.

## 13N: fault isolation and conservative recovery

A single daemon-owned five-second tick scans activation failures; no registry
read is performed when there are none. It skips busy control-plane locks,
attempts at most one eligible embedded Flux per tick, and backs off from five
to sixty seconds for the exact desired revision. Only enabled, failed embedded
activations with no observed instance or an older confirmed-stopped instance
can be retried. An existing running, same-revision stopped, or uncertain failed
instance is not automatically replaced. Worker ownership prevents fallback.
Retry passes through normal revision preparation and does not persist a new
revision, bypass authorization or modify the desired configuration.

Failed adapter start attempts are cleaned before restoring an older instance.
If cleanup is uncertain, the affected revision is quarantined in Failed state.
Adapter lifecycle panics are converted to generic lifecycle failures without
logging panic content; handler panic behavior remains net/http's normal
connection abort. Existing worker and ingress supervision remain in place.
Unexpected embedded HTTP listener exit now participates in the generation-
scoped backoff and is promptly reflected in observed diagnostics. Initial
embedded HTTP bind conflicts retain their existing reconciliation behavior.
No automatic remote execution or retry of non-idempotent operations is added.

## 13O: backpressure and resource exhaustion

* 128 simultaneous service HTTP requests across all Core HTTP listeners.
* Separate 32-request management admission and 128 management TCP connection
  cap. The independent readiness probe retains its own listener and does not
  consume management or service slots.
* Overload returns 503 with a stable overloaded code and Retry-After: 1.
  Tickets are released on normal return, cancellation and panic unwinding.
  There is no queued work or per-request goroutine added by admission.
* Embedded HTTP dispatch gives a contended lifecycle lock at most 100 ms,
  rather than waiting indefinitely behind another Flux's activation. This
  can produce a temporary unavailable response during control-plane changes.
* Aggregate diagnostics exposes the separate HTTP gate limits, active/peak
  counts, rejection count, and draining state. Linux also reports redacted
  SQLite filesystem available/total bytes and low-space state (below the
  larger of 128 MiB and 5% of filesystem capacity). This is a warning, not
  a guarantee of space or a blanket rejection of database writes. Existing
  descriptor-based file-transfer and artifact reserve checks, SQLite FULL
  durability, busy timeout, network/session budgets and processing quotas
  remain authoritative. No filesystem path is returned.

Limits are process-local admission bounds, not OS cgroup memory limits.
A heavily used listener can occupy the shared service slots; per-listener
and existing per-Flux/protocol controls still apply. This checkpoint does not
add a separate circuit breaker that might replay unsafe requests.

## Validation and acceptance

Tests exercise concurrent admission saturation, deadline-aware locks, drain
retry without premature DB closure, transient embedded activation retry and
backoff, uncertain cleanup quarantine, HTTP overload responses and low-disk
threshold calculation. Existing CI covers worker exit, interrupted transfers,
upstream failures, remote lease expiration, SQLite and network capacity.
Run both workflows, then perform isolated target-LXC stress/restart and
disk-pressure exercises with synthetic data. Measure shutdown and process
reaping against the systemd deadline; do not fill a production filesystem.
No target-host reliability or throughput claim is made based on CI alone.
