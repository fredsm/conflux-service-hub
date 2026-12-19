# Stage 9S–9U — Worker and placement management console

Schema 16 is unchanged. The existing React management console exposes the
worker configuration and process observation capabilities without changing
deployment defaults or broadening worker execution.

## 9S — Typed worker-group management

The Workspace → Worker groups page exposes desired enabled state, immutable
group revision, maximum Flux capacity, memory bytes and CPU quota percentage.
Administrators can create and edit groups using the existing protected
revision-checked PUT operation (CSRF and recent reauthentication required).
All authenticated roles with FluxRead can view groups and look up an exact
historical revision; only administrators see mutation controls. Editing a
group creates a new revision and invalidates prior pins, even if only the
name changes. There is no process launch, deletion, arbitrary unit, command,
socket, executable or identity editor.

Resource limits are configuration only; nonzero memory or CPU limits prevent
activation until real OS enforcement is implemented. The group page identifies
disabled groups, unavailable execution and limits that are not enforced.

## 9T — Typed Flux placement

The Flux editor supports embedded, shared-worker and dedicated-worker for
the existing candidate types (HTTP Proxy, API Relay, Direct Handler,
Transform and CDN). File Services remain embedded. Shared placement uses a
typed current group/revision selector; an existing stale pin stays visible
and must be explicitly repinned. Changing type to an incompatible placement
requires explicit runtime selection. Dedicated and embedded modes never
serialize group pins. Desired, draft and historical revisions display their
placement, and the editor no longer silently converts workers to embedded.

Saving a draft remains metadata-only. Worker validation separately shows
configuration validity, availability of the deployment supervisor, and
whether the executable contract is supported. Unsupported workers and
disabled/stale/limited groups cannot activate. The console checks the server
validation result again before confirming worker activation; the existing
server-side activation, exact-revision and authorization fences remain
authoritative.

## 9U — Operational diagnostics

A human-authenticated, FluxRead-protected GET /management/v1/worker-diagnostics
returns a bounded process-local projection: supervisor configuration and
availability, supported process count, exact assigned Flux/group revisions,
process state, active PID, timestamps, stable failure codes, retry plans and
backoff, reconciliation counters and worker IPC exchange activity. No raw
worker snapshots, tickets, paths, environment, secrets or process commands
are exposed; no mutation endpoint is added. During a reconciliation pass the
read does not wait for the manager lock; retry and reconciliation counters
are explicitly unavailable in that sample. Completed exchanges do not imply
HTTP application success. Counters reset with Core.

Listener and connectivity diagnostics now display the observed ingress owner,
PID and retry state from the 9M–9O service plane status. The existing
management and readiness binds are unaffected.

## Verification and remaining boundaries

Node serialization tests cover typed limits, stale pins, incompatible
placement, explicit transitions and activation gating. Browser CI covers
group create/edit, historical revision lookup, draft validation, repinning,
and role-based read-only controls. Go tests cover authenticated diagnostics,
disabled default state, redacted failure codes, and actual opt-in worker
process/dispatch status. Both CI workflows must pass.

No new schema, release binary, OS sandbox, systemd unit or deployment setting
is introduced. Only dependency-free static Direct Handler worker placement
is executable under the existing internal opt-in. CDN/cache, storage,
network/Vault delegation and file transfers remain Core-owned. Stage 9V–9X
adds native deployment activation, coordinated releases and acceptance.
