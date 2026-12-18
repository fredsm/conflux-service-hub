# Stage 9A–9C — Execution placement foundation

Stage 8 is CI-verified at `85acf5f`. Stage 9 introduces optional
independent execution without changing the default embedded deployment.
Schema **16** adds metadata only. No new processes, sockets, systemd
units, worker secret distribution or runtime execution are enabled here.

## 9A — placements and capability compatibility

| Mode | Placement contract | Execution at 9C |
|---|---|---|
| embedded | No worker group | Existing behavior |
| shared-worker | Exact worker group ID and current positive group revision | Unavailable |
| dedicated-worker | One Flux; no shared group reference | Unavailable |
| external | Existing roadmap vocabulary, not a managed process | Unavailable |

HTTP proxy, API Relay, Direct Handler, Transform and CDN are candidates for
future worker placement. Candidate status does not guarantee that every
pipeline, secret, cache or resource configuration will run independently.
HTTPS File Service, SFTP and WebDAV remain embedded until shared transfer,
quota, publication and recovery coordination is explicitly implemented.
Other roadmap capabilities remain unavailable.

The historical definition decoder continues reading old shared-worker
records with no group reference. New worker drafts require valid placement.
An embedded or dedicated definition cannot carry a shared-group reference.
A typed worker draft validates its service settings through a metadata-only
projection; its real placement is retained in the persisted draft and token.
This projection is never used to start a runtime instance. The orchestrator,
runtime library and durable desired-state write path independently reject
non-embedded activation at this checkpoint.

## 9B — schema and management API

The schema-15 migration adds `worker_groups` and
`worker_group_revisions` transactionally. Existing definitions, revisions,
draft tokens, storage ledgers, Vault and security records are not rewritten.
An embedded deployment thus needs no placement changes.

Example administrator group registration:

```http
PUT /management/v1/worker-groups/maps-content
```

```json
{
  "definition": {
    "id": "maps-content",
    "name": "Map content workers",
    "enabled": false,
    "max_fluxes": 8,
    "memory_bytes": 268435456,
    "cpu_quota_percent": 200
  },
  "expected_revision": 0
}
```

Group IDs use the existing Flux identifier grammar; the limit is 32 groups
and 1–64 Fluxes per group. The desired memory limit is either zero
(unset) or 64 MiB–64 GiB; CPU quota is 0 (unset) or 1–6400 percent.
These are configuration constraints, not claims that OS resource limits
are already enforced. No caller can specify a shell command, executable,
OS identity, socket path or arbitrary systemd unit. Changing group metadata
requires an authenticated human administrator, CSRF and recent
reauthentication; changes are audited and optimistic-revision checked.

Read endpoints:

- GET /management/v1/worker-groups (paginated; execution_available=false)
- GET /management/v1/worker-groups/{id}
- GET /management/v1/worker-groups/{id}/revisions/{revision}

To stage a candidate Flux via the existing draft API, set
`"runtime":"shared-worker","workerGroup":"maps-content","workerGroupRevision":1`,
or `"runtime":"dedicated-worker"` without group fields. Draft configuration
validation checks the current pinned group revision and existing registered
dependencies. Changing a group revision makes its old draft pin stale.
Valid metadata is not activation: validation reports
`configuration_valid:true, activatable:false, valid:false`.
Existing embedded Fluxes continue running while a worker placement draft
is staged. New non-embedded desired revisions cannot be saved even disabled.
Worker draft editing remains API-only until the typed management console
checkpoint; the earlier console does not silently convert them to embedded.
Group deletion is intentionally deferred until the reference/lifecycle
contract is established.

Upgrade with the established schema-aware updater procedure and matching
schema-16-capable updater. Do not force downgrade after migration or use an
older updater unable to verify the new schema. Release packaging and service
units remain unchanged at this checkpoint.

## 9C — runtime interface

The orchestrator now depends on the common ServiceExecutor interface:
lifecycle, status, close, exact-revision HTTP dispatch, HTTP activity and
revision-fenced CDN purge. EmbeddedExecutor remains its sole implementation.
No alternate execution fallback is introduced. Existing lease, cancellation,
preparation, recovery, storage and authorization behavior remains unchanged.

## Remaining Stage 9 checkpoints

- 9D–9F: secure local IPC, peer identity and scoped revision snapshots.
- 9G–9I: shared and dedicated worker runtime and supervision.
- 9J–9L: cross-process dispatch, streaming and placement reconciliation.
- 9M–9O: independent ingress and listener recovery.
- 9P–9R: revocation, cache coordination and resource/transfer boundaries.
- 9S–9U: typed worker and placement console, diagnostics.
- 9V–9X: native systemd integration, coordinated releases, failure tests
  and deployment acceptance.

New regression coverage checks schema-15 preservation, rollback of schema-16
DDL on conflict, group revisions and administrative authorization, stale
placement pins, draft validation and denial of worker activation. Foundation
and Native Deployment CI remain the checkpoint verification gates.
