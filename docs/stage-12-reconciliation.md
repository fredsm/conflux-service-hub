# Stage 12J–12L — Local reconciliation

Schema 23 adds bounded successful reconciliation receipts keyed by plan token,
linked to immutable deployment revisions. Existing deployments, Flux history,
Git snapshots and owners are unchanged. No new dependencies or root privileges.

## 12J — desired versus actual

GET /management/v1/blueprint-deployments/{id}/reconciliation compares the
approved deployment plan with durable owned Flux definitions and live
dependency metadata. Each member reports its actual revision and enabled
state, expected enabled state, and configuration classification: in_sync,
safety_stopped, unexpected_configuration, or retired. Missing or inconsistent
ownership fails closed. Dependencies report in_sync, changed, or unavailable.
With the orchestrator attached, runtime observation reports its revision and
state separately (unknown, in_sync, out_of_sync, activation_failed). Configuration
agreement is not a readiness or health guarantee.

## 12K — manual approval, deterministic plan

POST /management/v1/blueprint-deployments/{id}/reconciliation/preview accepts:

```json
{
  "id":"site",
  "expected_revision":2,
  "target":{"id":"site","blueprint_id":"demo","blueprint_revision":3},
  "allow_retire":false,
  "allow_resume":false
}
```

The target is an immutable local Blueprint revision, including one explicitly
imported from a Git snapshot. A different Blueprint identity may not take over
a deployment. Exactly one target or rollback_revision is required. A
rollback selects prior deployment inputs, not an old grant or runtime state.

The plan includes deterministic create/update/refresh/unchanged/retire/retain_retired
actions, observed revision and definition digests, resolved target and fresh
dependency pins. A changed dependency pin conservatively refreshes the target
members, advancing their Flux revisions to fence stale runtime leases. Retire and safety-stop/retired reactivation are separately
opt-in; unexpected configuration or collisions are always blocked. Preview
returns a blocked plan and reasons where applicable. Preview of an admissible
plan runs the actual desired-state writes under SQLite rollback, including
ownership and admission validation. It performs no runtime activation.
Limits: 64 lifetime owned identities per deployment, 32 active template
services, 128 deployment revisions and 2 MiB reconciliation plan. Retired
members stay owned and disabled; nothing is deleted, including history,
storage, credentials and resource definitions. They can be reintroduced only
via an explicitly approved target. The owner cannot be silently transferred.

## 12L — application, replay and recovery

POST /management/v1/blueprint-deployments/{id}/reconciliation/apply accepts
{request, token}, using the exact preview request and SHA-256 plan token.
All mutation routes require current BlueprintWrite and FluxWrite permissions,
recent authentication and CSRF. The token is a concurrency fence, not
authorization. The orchestrator validates each changed definition and the
store recomputes the plan in one transaction. A stale revision, dependency,
Flux state, collision or approval blocks the entire operation. The new
deployment snapshot, immutable history, owned Flux changes, audit event and
receipt commit together. Replaying a successful token with its original
request returns the committed deployment revision without reapplying runtime
operations. A true no-op does not allocate a revision or receipt.

Runtime attempts follow commit: removals first in reverse prior dependency
order, then changed/new Fluxes in target dependency order. Existing runtime
semantics apply; no atomic runtime cutover or readiness ordering is promised.
Partial activation failure is HTTP 202, listing failed IDs; no implicit
rollback. The durable target remains available for diagnosis and recovery.

POST /management/v1/blueprint-deployments/{id}/reconciliation/recover accepts
{flux_id, deployment_revision, flux_revision}. It retries exactly one owned
durable Flux through the existing runtime, with current authorization and
configuration validation; it does not allocate a revision or resume a stopped
service. Already matching runtime state is a no-op. Normal Core restoration
also retains its existing semantics.

To roll back, preview with rollback_revision instead of target, the current
expected_revision and any required retirement/resume flags, then apply that
exact preview. Rollback revalidates today's dependencies and creates a new
forward revision. Historical configuration is never a way around revoked
access or unsupported placement.

Approval policy in this batch is manual only; a repo update or refresh does
not automatically import, plan or deploy. Unattended automation, topology,
remote agents, typed UI and production validation remain subsequent work.
