# Stage 13G–13I — Metrics and health

Schema remains **26**. There is no new external telemetry service, metrics
database, background collection goroutine or exposed port.

## 13G: common metrics and aggregation

Authenticated management GET /management/v1/observability returns a
typed snapshot. It aggregates existing listener and upstream counters,
network resource reservations, running embedded HTTP-capable instances,
desired/observed Flux counts, worker dispatch and process state counts,
agent online/disabled/unavailable counts, transfer operation metrics,
processing reservations, software-acquisition status, and database
connection statistics. It does not count the same request twice by
adding listener requests to Flux requests. Existing per-Flux, listener,
worker, agent and transfer APIs remain authoritative for their detailed
views. No listener addresses, IDs, credentials, raw error text or
request content are included in the aggregate.

The aggregate requires a secure human session with SystemRead; existing
machine scopes are unchanged. It is not registered on the updater probe
or service listeners. Existing /healthz and /internal/ready semantics
are unchanged.

## 13H: latency and resource sampling

HTTP proxy, relay, direct/transform, and CDN observed instance counters
include latency buckets (disjoint counts, millisecond inclusive upper
bounds 1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000, 30000 and overflow).
A terminal observation increments one atomic counter. Rejections and
aborts inside the HTTP Flux are included; pre-Flux network admission
is not. Snapshots are approximate under concurrent requests. No
request-specific metric labels or persistent writes.

Per-Flux HTTP metrics expose lifetime-average request and byte rates
when a running instance is at least one second old. These are not
instantaneous rates. Platform embedded_http aggregates **currently running
observed instances**, not a monotonic historical total; replacement
and stop can decrease counters. The platform also sums eligible instance
lifetime-average rates and reports the number of contributing instances. UDP, TCP, transfer, worker and upstream
counters retain their existing separate semantics; do not interpret a
long-lived TCP session duration as HTTP request latency.

On-demand process sampling uses Go runtime metrics (heap objects, total
Go runtime memory, goroutines, GOMAXPROCS and GC cycles). On Linux,
actual Core process RSS and cumulative CPU seconds are collected from
/proc/self/status and getrusage; CPU percent of one core is calculated
from successive samples, with the sample interval exposed. First or
unsupported OS samples omit unsupported fields; 100% means one fully
used CPU core and multithreaded use can exceed it. Repeated calls within
one second reuse the same measurement. The monitor start time denotes
the start of sampling, not daemon uptime.

Workers are reported separately as process counts and dispatch metrics;
per-worker CPU/RSS requires process-identity-safe sampling and remote
resource utilization requires an authenticated agent telemetry contract.
Neither is estimated from the Core process. No profiling listener is
enabled.

## 13I: health semantics

Health is a management snapshot, independent of updater readiness.
Each section reports ready, degraded, unavailable, unknown or disabled.
Desired enabled Fluxes and listeners are ready only when observed
running at the matching revision. A failed latest listener reconciliation
is degraded; historic error counts alone are not a health verdict.
Worker retries, lost worker availability, offline/stale/revoked agents and
software recovery are reported. Unexpected running disabled Fluxes/listeners are degraded. An unconfigured
agent listener remains disabled even if advisory topology nodes exist.
Disabled optional facilities do not
degrade overall health. Busy reconciliation samples are unknown; missing
measurements are omitted rather than presented as zero. Overall state
takes unavailable, then degraded, then unknown, then ready precedence.
DB work is bounded by the request's three-second context; control-plane
lock contention uses try-locks for the aggregate.

The snapshot has no global transactional consistency warranty: runtime
counters, database reads and process observations occur independently.
Historical incidents, long-term usage, external exporting and the
observability UI are separate later work. Existing authorization,
durability, default embedded execution and deployment opt-ins are unchanged.

## Validation

Unit tests cover histogram bounds/concurrency, process sampling cache,
revision-aware aggregation and rate availability, health priority,
redaction and management HTTPS/session access. This batch also fixes a
duplicate test helper name in the 13D–13F Go Foundation vet failure.
Both existing CI workflows remain required before Stage 13J–13L.
