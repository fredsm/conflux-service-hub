# Architecture baseline (proposed contracts, alpha)

## Control and execution
The orchestrator reconciles desired Flux definitions with observed state. A Flux is a configured service, not a goroutine or a library entry. Separate desired enabled state from observed state. Runtime adapters expose apply/start/stop/status. An embedded implementation comes first, then independently supervised systemd workers with local Unix sockets; external services are connected through authorized APIs. Workers may continue on their last validated snapshot only under explicit credential expiry and revocation policy. Shared ingress must own shared ports; dedicated workers can bind exclusive addresses. A core restart must not be assumed to preserve traffic until independent ingress is implemented.

## Configuration and persistence
SQLite on local disk is authoritative; migrations, foreign keys, WAL, busy timeout and consistent backup are planned. Separate draft, validated, active and observed revisions. Compile immutable snapshots before activation. Reserve listeners before publishing; retain the prior revision on failure. Define crash recovery between database commit and runtime activation. UI, API, CLI, JSON/YAML and future Git reconciliation use the same validation path. Blueprints bundle Fluxes, dependencies, resources and profiles, never plaintext secrets.

## Library and resources
Capability descriptors advertise protocol, configuration schema, execution modes, buffering and permissions. Resources are registered storage roots, upstreams, identity/certificate/secret references and trust profiles. Mounted NAS paths are supplied by the host; no unrestricted mounting. CDN supports local/remote origins, range streaming and optional caching. FTP/FTPS, SFTP and WebDAV are distinct protocols, with their own authentication and write permissions. GPS maps are content; GPS routing is external compute.

## Data plane
Distinguish stream passthrough (opaque TCP/TLS, UDP) from HTTP application processing. Resolve listener and route, enforce mandatory authentication/authorization and resource limits, run bounded request steps, invoke handler (relay, local processing, CDN), run response steps. Steps declare streaming or bounded buffering requirements. No arbitrary code execution; restricted expressions, schema validation and deterministic mappings. Upstream retries only when safe. TLS termination and verified upstream TLS are independent; mTLS identifies clients and services but authorization remains required.

## Security
Management listener separate from service ingress. Management is loopback-only; authenticated management access requires HTTPS, and all protected operations enforce permissions. A dedicated loopback updater readiness listener exposes only health/version/schema; no production exposure before the final deployment gate. Vault master-key provisioning, rotation and recovery require explicit design. Scope secrets to runtime/service. Protect against SSRF, path traversal, header smuggling, cache leaks, unsafe archive extraction and resource exhaustion. No privileged core; transparent interception and deployment operations use narrowly scoped helpers. Logging redacts credentials and sensitive payloads. Threat model and security testing precede exposure.

## Observability
Per-Flux lifecycle, connections, request count, errors, latency, bytes, cache and step timings; per-module log levels, request correlation and audit. OS metrics per worker; distinguish estimates for embedded instances. Bounded retention. No SQLite write per request.

## Management experience
React/TypeScript compiled into Go is planned; current embedded HTML is a read-only foundation. Overview, topology, Flux registry, groups/templates/blueprints, library, resource manager, pipeline builder, runtime manager, listeners, security, diagnostics, software management and maintenance. All mutations ultimately through one versioned management API. Test and preview before applying changes.

## Native deployment and software lifecycle
Debian LXC, non-root systemd service, /opt/conflux/releases and current symlink; /var/lib/conflux local persistent state; external content roots explicitly permitted. GitHub Actions builds amd64/arm64 releases, signed manifests and artifacts. Independent updater performs staged verification, backup, drain, migration, health checks and recovery. Never restore an old DB silently after new production writes. Private GitHub download credentials are read-only. Optional offline upload. External Software Management Flux capabilities reuse release/artifact interfaces, CDN, Vault and policies; remote installation needs explicit authorization and restricted agents/adapters. Docker optional later.

## Current implementation
Model validation, catalog marked unavailable, execution interface, loopback-only read-only management HTTP, embedded HTML, graceful shutdown, initial tests and sample systemd unit. Stage 1A–1C adds a core lifecycle, pure-Go SQLite driver, initial transactional migration, persistence and database health reporting. Production security, runtime adapter, updater and functional data plane remain pending.

## Stage 1D–1G checkpoint
Schema 2 persists desired Flux definitions and monotonic revisions. Optimistic writes reject stale revisions. Library factories register compiled capabilities; catalog-only entries remain unavailable. Embedded execution supports independent lifecycle and replacement recovery. Orchestrator persists desired state before activation, reports desired/observed revision mismatch, and restores on startup. Failed activation does not erase desired state; full draft/active revision history and dependency validation are Stage 1H/1I. Only test factories exercise execution so far. Read-only registry API exposes status, not capability settings or credentials. Lifecycle operations are serialized globally for this initial implementation; per-instance scheduling, failure supervision and stronger resource isolation remain future work.

## Stage 1H–1K checkpoint
Schema 3 adds transactional Flux revision history (backfilled from the latest schema 2 definition), persistent drafts, and a typed resource metadata registry. Draft activation uses optimistic base revisions; rollback creates a new revision. Desired state is still persisted before runtime activation; failed activation can leave a desired/observed mismatch. Resource existence and policy/pipeline kind checks are implemented, but execution with references remains blocked until scoped delivery and enforcement exist. Resources are create-only at this checkpoint. Diagnostics provides a bounded in-memory lifecycle journal, not durable audit, subscription delivery or configurable log levels. No new management mutations are exposed. Integration tests cover migration, drafts, stale writes, rollback, fail-closed reference handling and concurrent event retention.

## Stage 3A–3C checkpoint
See [management foundation](stage-3-management.md) for the security contracts, schema 4, local administrator provisioning and independent schema-aware updater probe. No service data plane or authenticated management session is delivered at this checkpoint.

## Stage 3D–3F checkpoint
See [human identity and security](stage-3-human-security.md) for schema 5, HTTPS sessions, RBAC and audit.

## Stage 3G–3I checkpoint
[Client security](stage-3-client-security.md) initially introduced schema 6 and machine principals. [Reusable client policies](client-policy-library.md) supersede the scoped credential model in schema 27: credentials authenticate a single client, independent policies are assigned to clients, and live default-deny authorization evaluates those assignments.

[Vault foundation](stage-3-vault.md) provides AES-GCM encrypted records and separately persisted master keys on schema 7, metadata-only management endpoints, explicit Flux grants and an internal resolver. Service-specific injection remains a later stage.

## Stage 10A–10C checkpoint

[Software Management foundation](stage-10-foundation.md) adds revisioned registry and software definitions, schema 17 and scoped metadata-only Vault grants. No provider or deployment operation is active. Future external deployment is a distinct opt-in agent, never the independent CONFLUX updater or same-UID Core worker.


Stage 11A–11C: [Network service configuration foundation](stage-11-foundation.md) on schema **18**. Typed TCP/UDP/Forward Proxy drafts, network endpoints, destination policies and protocol-aware listener metadata are configuration-only. No new service sockets, DNS resolution, destinations or execution are enabled; existing services retain their current behavior. 11D–11F introduces TCP execution.

## Stage 12A–12C checkpoint

[Blueprint foundation](stage-12-foundation.md) adds versioned, typed reusable Flux templates, named parameters/resource requirements, dependency validation and schema 20. A Blueprint is not a Flux or runtime assignment; deployment ownership, parameter resolution and live dependency admission remain later checkpoints. Existing execution and security boundaries are unchanged.

## Stage 12D–12F checkpoint

[Local Blueprint deployments](stage-12-deployment.md) resolve typed inputs and existing resource bindings, preview transactionally, then instantiate exact approved plans under exclusive Flux ownership on schema 21. Runtime application uses the existing orchestrator and is not an atomic multi-service transaction. Reconciliation, Git and remote orchestration remain later checkpoints.

## Stage 12G–12I checkpoint

[Git configuration sources](stage-12-git.md) add a read-only provider registry, scoped Vault grants, commit-pinned immutable snapshots and explicit Blueprint import provenance on schema 22. The existing native transport and Vault security boundaries are retained; no source code execution or automatic reconciliation is enabled.


Stage 12J–12X completes [reconciliation](stage-12-reconciliation.md), [topology](stage-12-topology.md), [remote agents](stage-12-remote-agent.md) and [native acceptance](stage-12-acceptance.md) on schema 26.

Stage 13A–13C: [performance baseline and offline profiling](stage-13-performance.md), unchanged schema 26. Runtime optimization and production acceptance remain subsequent checkpoints.


Stage 13D–13F: [Bounded streaming, timer, CDN cache and SQLite query optimizations](stage-13-optimization.md) on unchanged schema 26. Scoped upstream snapshots and durability/authorization fences remain unchanged. Target LXC performance acceptance remains pending.


Stage 13G–13I: [Central metrics, latency/resource observations and protected health aggregation](stage-13-observability.md) on unchanged schema 26. No new listener or background collector; the updater probe is unchanged.


Stage 13J–13L: [Structured lifecycle logs, opt-in HTTP/Flux and pipeline tracing, filtered bounded diagnostic history and export](stage-13-logging.md) on unchanged schema 26. Existing security audit, updater probe and deployment defaults remain separate.

Stage 13M–13O: [Shared-deadline shutdown, conservative runtime recovery and overload protection](stage-13-reliability.md) on schema 26. Authorization and deployment opt-ins remain unchanged; target LXC stress and stop-time acceptance are required.

[Central Certificate Manager](stage-b-certificate-manager.md) provides a standalone Vault-backed certificate inventory, strict imports and optional self-signed identity generation (B1–B3, schema 27). Issuance, trust integration and external key export are staged separately.
