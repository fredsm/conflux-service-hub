# Stage 13J–13L — Structured diagnostics and tracing

Schema remains **26**. Existing durable security audit and updater readiness
remain separate. No new service, port, dependency, database table, background
collector, log file or persistent trace store is introduced.

## 13J: structured lifecycle logging

Core lifecycle, orchestrator transitions and listener reconciliation emit
slog JSON to stderr (systemd journal under native deployment). Each record
contains time, level, a fixed message, an allowlisted module/action and a
success flag. Successful listener reconciliation is debug; other successful
lifecycle events are info; failures are warn, and Core termination errors are
error. Worker dispatch failures remain in the bounded journal rather than
being emitted at request rate to the host log. Module thresholds are configured at restart in /etc/conflux/conflux.env:

```sh
CONFLUX_LOG_LEVELS=core=info,orchestrator=info,dataplane=warn
```

All modules default to info. Unknown modules, levels and duplicate entries are
rejected. The sink does not format error objects, addresses, arbitrary event
messages or IDs. Core termination logs intentionally omit underlying raw error
text; management/agent net/http default error logs are discarded rather than
expose TLS peer addresses, arbitrary error strings or panic stack text.
Existing operator CLI outputs, independent updater and companion processes are
not converted to this Core lifecycle logger.

The legacy lifecycle journal accepts only known labels and constrained
registry IDs; invalid validation-request IDs are omitted. Audit records and
existing detailed management diagnostics retain their own security contracts.

## 13K: request correlation and Flux execution

Detailed tracing is off by default. Enable at Core restart with
`CONFLUX_TRACE_HTTP=true`; optionally add `CONFLUX_TRACE_PIPELINE=true`.
The latter requires HTTP tracing. Exact true/false values are accepted.
For each traced HTTP service listener request (including rejected requests)
Core creates a random 128-bit request ID; the client receives
`X-Conflux-Request-ID`. Inbound correlation headers cannot establish identity
and are stripped before dispatch; the ID is not sent to the upstream.
Entropy failure skips tracing rather than changing service availability.

The request context links listener admission/dispatch, exact admitted Flux
ID/revision and embedded HTTP Proxy, API Relay, Direct/Transform and CDN
terminal observations. Listener/dispatch outcomes do **not** imply a 2xx
response; HTTP adapter observations carry the observed status when available.
File services and worker execution have Core dispatch-level observations
only. Traces are local Core context; no trace headers, credentials or new
data are sent across IPC or remote agents. Management retains its existing
server-generated X-Request-ID; management request tracing, TCP/UDP/SOCKS/
CONNECT session traces and distributed trace export are not added here.

Optional pipeline step timing records ordinal, direction, elapsed
microseconds and outcome (completed, skipped or failed); it does not
record step IDs, conditions, arguments, payloads, key IDs, decrypted data or
raw errors. The metadata can still reveal operational behavior; enable
only for a limited diagnostic window. Restart without the opt-ins to
disable tracing. The trace ring is volatile and can lose old events under
high load; it is not an audit or guaranteed completeness mechanism.

## 13L: bounded journal, filtering and export

The lifecycle journal is still 512 events in Core, but uses constant-time
overwrite instead of shifting the entire slice when full. An independently
bounded trace ring retains up to 2048 events and cannot evict lifecycle
history. Snapshots are copies ordered oldest-first. No trace is emitted to
slog on the request path. Fields are bounded, no uncontrolled labels are
retained, and the disabled service path does not generate a trace ID.

Human sessions with EventsRead (including built-in viewer) may use:

* GET /management/v1/diagnostics/history
* GET /management/v1/diagnostics/export (same JSON page, fixed attachment name)

Both support kind=events (default) or kind=trace, limit (1–1000, default
100), after (exclusive sequence cursor), flux_id, and action. Events support
component and success; traces support request_id and outcome. Invalid,
unknown, duplicate or incompatible filter parameters are rejected. Example:

```text
/management/v1/diagnostics/history?kind=events&component=orchestrator&limit=100
/management/v1/diagnostics/export?kind=trace&action=http&limit=100
```

Use next_after for the next page, more to see whether a matching record
remains in the current snapshot, and history_lost to detect eviction after
a nonzero cursor. oldest_sequence/latest_sequence are per ring and reset on
Core restart; a cursor must be discarded when Core restarts. The enabled
flag distinguishes a disabled trace ring from an empty one. Exports include
only typed retained metadata, never external system logs or arbitrary
filesystem content; treat registry IDs and correlations as operationally
sensitive. Existing GET /management/v1/events shape and machine scope are
unchanged; the new endpoints are human-session only and absent from the
updater probe and service listeners.

## Validation

Tests exercise ring eviction and concurrent trace writes, log-level
validation and redaction, pipeline timing and failures, real TLS listener
correlation/spoof rejection, secure human-session RBAC, filter validation
and export boundaries. Existing Foundation and Native Deployment CI remain
required. Management UI and production acceptance remain later checkpoints.
