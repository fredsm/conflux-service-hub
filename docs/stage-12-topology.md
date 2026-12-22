# Stage 12M–12O — Topology and placement foundation

Schema 24 adds a durable local Core identifier, node metadata, immutable node
revisions, and two scoped management permissions. Standalone installations
automatically have a single protected node, local-core. Existing Flux,
Blueprint, Git and worker state is unchanged.

## 12M — node registry and capabilities

GET /management/v1/topology/nodes lists up to 64 nodes (including Core).
PUT /management/v1/topology/nodes/{id} accepts {definition,expected_revision}
with revision 0 for new nodes. GET /management/v1/topology/nodes/{id}/revisions/{revision}
reads immutable history (128 revisions per node). A node contains id, name,
kind (local or remote), enabled, bounded labels, and expected_capabilities
(type/runtime tuples). The local node may be renamed and labeled but cannot
be disabled, removed, impersonated, or given declared capabilities. Its random
database-persisted Core identity survives restart and upgrade; a restored
database retains identity, so cloning a live Core is not an enrollment method.

Local reported capabilities come from the runtime library and an available
worker supervisor; worker execution is still restricted to static direct
handlers. Remote declarations are only planning metadata; no credentials,
address, enrollment, heartbeat, or communication is initialized. Remote nodes
are unenrolled (or disabled); they have no reported capabilities. No API
accepts reported capabilities, Core identity or remote runtime status.

TopologyRead is available to existing built-in reader roles; TopologyWrite
is granted only to administrators, with recent authentication, CSRF, live
authorization, expected revisions, and audit. No privilege expansion for
agents or native processes occurs.

## 12N — topology graphs

GET /management/v1/topology/fluxes/{id} returns a focused graph of current
Flux metadata, explicit resource/policy/pipeline/worker-group references,
desired local placement and ownership. GET /management/v1/topology/deployments/{id}
adds the approved Blueprint revision, current owned Flux revisions, active
and retired members, explicit service dependency edges, and deployment-wide
resource requirements and approved metadata pins. Graph vertices and edges
are deduplicated and sorted; bounded at 2,048 vertices and 4,096 edges.
Dangling/corrupt ownership or invalid graph contracts fail closed. The
graph shows configuration relationships, not network traffic, resource
readiness, runtime health, settings, private key material or decrypted Vault
values. Pin and reference vertices are not proof that a dependency remains
available. Runtime observation remains in the existing Flux/reconciliation APIs.

## 12O — advisory placement

POST /management/v1/topology/placement/preview (CSRF protected, read scope)
accepts exactly one source: flux_id + expected_revision, deployment_id +
expected_revision, or blueprint (the existing ResolveRequest, including
pinned Blueprint revision). Optional constraints include allowed_nodes and
required_labels. Unknown node IDs and invalid/duplicate constraints fail
closed. Example:

```json
{"deployment_id":"site","expected_revision":2,
 "constraints":{"allowed_nodes":["local-core"],"required_labels":{"zone":"east"}}}
```

The engine evaluates each service against every registered node, listing
declared/reported capability match, eligibility and fixed rejection reason
codes. Core metadata validation reuses managed Flux constraints, resource
and Vault-reference validation, worker group/process limits, native file
service and approved listener gates. Prospective Blueprint plans check
identity collisions and resource pins; deployed plans use current durable
Flux state (including any emergency stop) and flag changed/missing approved
dependency pins. Disabled services can be assessed hypothetically without
being enabled. Even matching remote declarations cannot select a remote
node: enrollment is absent. Default unconstrained selection considers
local-core only if trusted local capabilities and metadata checks agree.

The SHA-256 result token is informational, not an authorization or an
activation token. No placement policy is persisted or applied yet; constraints
are request-scoped. The preview evaluates per-service eligibility and current
capacity, not simultaneous capacity reservation, host health, dependency
readiness, network availability or deployment feasibility guarantees.
Existing Core admission remains authoritative. No automatic migration,
remote execution or fallback is introduced. Stage 12P–R establishes
authenticated agent identity and capability reporting before distributed
orchestration can begin.
