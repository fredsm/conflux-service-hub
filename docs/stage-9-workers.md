# Stage 9G–9I — Staged worker runtime and process supervision

Schema remains **16**. Worker process launch and lifecycle are available only
through trusted in-process Core integration. The default daemon starts no
worker supervisor, no worker socket, and no child process. The existing
embedded executor and desired-state activation gate remain unchanged.

## 9G — Dedicated and shared worker entrypoint

The existing CONFLUX executable has one internal entrypoint,
`--worker-bootstrap`, dispatched before normal flags, environment-based
configuration, database/Vault initialization or service listeners. It is not
a separate installation, executable selected from a Flux, API, or normal
operator command. Invoking it without a valid private launch channel fails.
Linux-only workers must run unprivileged.

The launch uses `/proc/self/exe` (the Core's currently running image), a fixed
argument, empty inherited environment, no service working directory, and two
anonymous inherited pipes (descriptors 3 and 4). No ticket or configuration
is in argv, environment or disk. The child validates the actual parent
PID/UID/GID and then performs the Stage 9D–9F authenticated registration.
Only the scoped snapshot is supplied to its immutable local catalog.
The catalog accepts exact assigned revisions of HTTP proxy, API Relay,
Direct Handler, Transform and CDN candidates; file-service placements remain
unsupported. Readiness confirms the exact plan, not service availability.
No HTTP dispatch, network clients, storage handles, pipeline execution,
or Vault operation is provided by this checkpoint.

## 9H — Shared/dedicated lifecycle supervisor

A trusted Core caller may explicitly open the supervisor on a separately
provisioned worker IPC socket. Binding and permission setup must succeed
before launches are accepted. Core owns the supervisor and closes it before
the registration broker/database. Each shared plan reserves its entire group
and exact assigned Fluxes; a dedicated plan reserves exactly one Flux.
Reservations persist for the child lifetime, independently of the short
registration metadata TTL. Overlapping groups/Fluxes and duplicate worker
IDs are rejected until the previously owned child has terminated and been
reaped. Maximum tracked processes/status records: 64; only terminal history
can be evicted. Worker IDs, assignment lists, and status projections are
defensive copies.

Status is internal and redacted: starting, ready (catalog only), stopping,
stopped or failed; PID, exact plan, start/end time and stable failure reason.
No new HTTP management operation is enabled. Registration and bootstrap have
bounded deadlines. The parent confirms both a child readiness acknowledgement
and exact broker registration, and only then marks the catalog ready.

## 9I — Cancellation, exit detection and cleanup

The inherited control pipe is also a parent lifetime channel. After the
bootstrap envelope the only valid input is EOF. The supervisor closes the
writer on cancellation, stop, shutdown or startup failure. Kernel descriptor
cleanup also delivers EOF when Core exits unexpectedly. Normal child cleanup
clears its catalog. The parent waits up to two seconds for graceful exit,
then kills and reaps the direct child if necessary. Unexpected exit is
reported as failed and revokes registration; a later explicit Start can
retry the same plan. There is no autonomous restart loop before desired
placement reconciliation and backoff policy are introduced in 9J–9L.
Unexpected IPC listener failure cancels the supervised children. Core shutdown
waits for children and socket cleanup, and rejects subsequent starts.

## Security and deployment boundary

This is **trusted same-account process separation, not an OS sandbox**.
The child entrypoint has no database or Vault initialization code path,
but a same-UID process is not a filesystem or privilege boundary. An
independent worker service identity, enforced cgroup/OS limits, filesystem
isolation and production deployment authorization are subsequent checkpoints.
Configured group limits are metadata, not enforced limits. Worker traffic
dispatch, live dependency and policy fences, automatic reconciliation and
independent listeners remain disabled. No new release executable, systemd
unit, public port, schema change, or deployment flag is introduced.

## Verification

Regression tests cover exact catalogs and defensive copies, unsupported Flux
types, inherited launch framing, actual Linux child registration, shared
and dedicated PID separation, duplicate ownership, graceful stop, unexpected
exit, explicit restart, denied registration, cancellation, socket cleanup,
and unprovisioned child invocation. Foundation CI additionally checks that
the built CONFLUX executable cannot enter worker mode directly. Both
Foundation and Native Deployment CI remain required before 9J–9L.
