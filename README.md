# CONFLUX - Your Private Service Cloud

**Connect � Orchestrate � Transform � Secure � Deliver**

CONFLUX is a self-hosted service connectivity and data orchestration platform. Build a capability once, configure it anywhere, deploy on demand, manage centrally. A **Flux** is an independently configured operational service; the **Flux Library** contains reusable capabilities, not running instances.

## Architecture
```text
Management UI / API / CLI / Flux as Code
                  |
Flux Orchestrator: registry, lifecycle, dependencies, configuration
                  |
Flux Library + Resources + Profiles + Pipelines + Policies
                  |
Execution: embedded | shared worker | dedicated worker | external
                  |
Clients <-> listeners / routes / handlers <-> services / storage
                  |
Foundation: SQLite, Vault, TLS/mTLS, diagnostics, metrics, events
```

Go backend, SQLite configuration store, planned React/TypeScript embedded UI. Native Debian/Proxmox LXC with systemd is the primary target; no mandatory Docker, Coolify or external proxy. Use an unprivileged LXC and non-root service. Advanced network interception requires separately authorized privileges and environment testing.

## Flux Library vision
| Category | Planned capabilities |
|---|---|
| Connectivity | HTTP(S) reverse/forward proxy, TCP/UDP, TLS passthrough, transparent interception |
| API | Relay, transformed relay, direct handlers, webhooks, conditional routing, aggregation |
| Processing | Request/response mapping, JSON validation, expressions, configurable pipelines |
| Security | TLS termination/origination, mTLS both directions, identity, authorization, rate limits |
| Cryptography | Authenticated payload encryption/decryption, signatures, hashing, key rotation |
| Content | Private CDN, local/mounted/remote storage, range requests, streaming, caching |
| File transfer | HTTPS upload/download, SFTP, WebDAV, optional FTP/FTPS |
| Software | Release monitoring, verified artifacts, distribution, installation/update adapters |
| Integration | WebSocket, MQTT, external service connectors |

Register resources once (filesystem roots, NAS mounts, HTTP origins, upstream endpoints, certificates, trust profiles and secret references). Reuse them across Fluxes, profiles and pipelines. A GPS routing Flux maps and relays to an external routing engine; CONFLUX does not calculate routes. A map CDN serves PMTiles from registered storage. HomeAgents remains responsible for general automation.

## Runtime and management
Embedded execution is the initial default. Later systemd-supervised workers may host groups or dedicated Fluxes independently of the core, using scoped configuration snapshots and Unix sockets. Remote agents use mTLS. External applications remain independent. Shared ingress owns shared ports and routes to handlers. Each Flux has lifecycle, configuration, health, metrics, limits and diagnostics; process-level resource measurements are distinguished from estimates.

Management navigation: Overview, Fluxes, Groups, Blueprints, Flux Library, Pipelines, Listeners, Connections, Resources, Security/Vault/Certificates, Observability, Software Management, Administration/Updates. UI/API/CLI and Flux as Code JSON/YAML use a common validation and activation path. SQLite owns persistent desired state and revision history; immutable runtime snapshots keep database reads out of the traffic path. Git-managed definitions require explicit ownership and reconciliation.

## Security and operation
Default deny, verified upstream TLS, scoped identities and secrets, bounded bodies and concurrency, streaming where possible, explicit egress policy and safe filesystem roots. Keep mandatory authorization outside freely editable pipeline steps. Never log credentials or plaintext sensitive payloads. No arbitrary deployment shell by default. Independent self-updater implements: signed GitHub releases, staged versioned binaries, consistent SQLite backup, health checks and rollback; separate from optional external software management. Private release credentials are read-only. Native installation and offline signed updates are implemented. Stage 3C adds local administrator bootstrap, schema 4, optional management TLS, and a dedicated updater readiness probe. Stage 3D-3F implements schema 5, HTTPS-only human authentication, RBAC, persistent sessions and audit. Anonymous protected API access remains denied. See [human security](docs/stage-3-human-security.md). See [management foundation](docs/stage-3-management.md).

## Development
This is an early foundation, not a production-ready gateway. The stable branch is main; active development is dev. See the development branch for architecture, roadmap, source and tests.

Stage 3G-3I adds [client identities, credentials and policy enforcement](docs/stage-3-client-security.md) on schema 6.
Stage 3J-3L adds [Vault encryption, versioned secrets and scoped Flux references](docs/stage-3-vault.md) on schema 7.

Stage 3M-3R adds the [management console and native deployment runbook](docs/stage-3-console.md): Flux draft/lifecycle API, embedded React UI, security administration, and native TLS integration tests. Planned services remain unavailable until their implementation stages.

Stage 4A-4C adds [typed connectivity configuration](docs/stage-4-connectivity.md) on schema 8: shared upstream/storage resources, service listener and route definitions, conflict validation, and protected management API. No service sockets or traffic are activated at this checkpoint.

Stage 4D-4F adds [certificate and trust management](docs/stage-4-tls.md) on schema 9: encrypted atomic TLS keypairs, explicit CA trust, version-pinned profile validation and rotation, and metadata-only status. Service-side TLS/mTLS remains a subsequent stage.

Stage 4G-4I adds [secure service transport](docs/stage-4-transport.md) on schema 10: inbound TLS/mTLS snapshots, scoped certificate identities and live policy admission, verified outbound TLS and explicit CIDR/DNS egress rules. Integration tests open test listeners; production listener lifecycle and dispatch follow in Stage 4J-4L.

Stage 4J-4L adds [live service listener lifecycle, route admission and revision-safe dispatch](docs/stage-4-runtime.md) on schema 11. Listeners remain disabled until explicitly enabled; existing management/readiness sockets are protected, and unavailable Flux adapters fail closed.

Stage 4M-4O completes the [connectivity management console, operational diagnostics, route preview and validation gates](docs/stage-4-console.md) on schema 11. Service capabilities are not available until their own implementation stages; real LXC acceptance remains separate from CI.

Stage 3S adds [trusted management ingress and console stylesheet rendering](docs/stage-3s-management-ingress.md), with explicit direct HTTPS or trusted reverse proxy modes and unchanged loopback defaults.

Stage 3T adds [the independent Update Manager control service and management UI](docs/stage-3t-update-manager.md), with verified release channels, scheduled same-schema updates and accurate connection status.

Stage 5A-5C adds [shared startup configuration and typed HTTP Flux preparation](docs/stage-5-foundation.md) on schema 11. This foundation preceded the HTTP forwarding adapters.

Stage 5D-5F introduces the [functional HTTP reverse proxy](docs/stage-5-http-proxy.md) using scoped routing, path/query mapping and bounded forwarding on schema 11. Stage 5G-5I adds [API Relay, Vault-backed upstream authentication and HTTP gateway security](docs/stage-5-relay-security.md). Stage 5J-5L adds [bounded streaming and per-Flux deadlines](docs/stage-5-streaming.md) for both adapters.

Stage 5M-5O completes [HTTP activity, typed Proxy/Relay configuration and acceptance gates](docs/stage-5-console.md) on schema 11. Final CI and real LXC acceptance are separate verification gates.

Stage 6A-6C adds [typed processing contracts, immutable pipeline revisions and bounded execution](docs/stage-6-foundation.md) on schema 12. Pipeline traffic integration, mapping and cryptography remain subsequent checkpoints.

Stage 6D-6F adds [bounded JSON mapping, validation, conditions and content conversion](docs/stage-6-mapping.md) on schema 12. HTTP integration remains disabled until the next checkpoint.

Stage 6G-6I adds [pinned HTTP processing and direct/transform Fluxes](docs/stage-6-http-processing.md) on schema 12. Streaming remains unchanged without pipelines; cryptographic capabilities are not yet enabled.

Stage 6J-6L adds [bounded cryptographic primitives and pipeline hashing](docs/stage-6-cryptography.md) on schema 12. Keyed encryption, MAC and signatures remain internal-only until Vault-backed execution is authorized.

Stage 6M-6O adds [Vault-backed keyed pipelines and protected pipeline management](docs/stage-6-vault-processing.md) on schema 13. Typed operation grants and the durable AES-GCM usage ledger protect runtime key use.

Stage 6P-6R adds the [Pipeline Builder, typed Vault operation grants, pinned Flux selectors and final Stage 6 acceptance coverage](docs/stage-6-vault-processing.md) on schema 13. Full Stage 6 verification uses the existing Foundation and Native Deployment CI workflows.

Stage 7A-7C adds [CDN and cache policy contracts, schema 14 and the secure read-only storage library](docs/stage-7-foundation.md). CDN runtime delivery and cache execution remain unavailable until subsequent checkpoints.

Stage 7D-7F enables [authenticated local and mounted CDN delivery, HTTP ranges and revision-scoped storage](docs/stage-7-local-cdn.md) on schema 14. Stage 7G-7I adds [registered remote origins and ordered hybrid delivery](docs/stage-7-remote-cdn.md). Stage 7J-7L adds [bounded whole-object memory and disk caching](docs/stage-7-cache.md).

Stage 7M–7O enables [aligned disk segment caching, strong-validator revalidation and protected cache lifecycle controls](docs/stage-7-segments.md) on schema 14.

Stage 7P–7R adds [shared read-scoped storage, admitted-path fencing and bounded source diagnostics](docs/stage-7-storage-service.md). Stage 7S–7U adds the [typed CDN and cache policy console, storage diagnostics, deployment runbook and acceptance coverage](docs/stage-7-console.md). Stage 7 implementation is complete on schema 14; final CI and real LXC acceptance are separate verification gates.

Stage 8A–8C adds [shared file-service contracts, typed file shares and schema 15](docs/stage-8-foundation.md). HTTPS File Service, SFTP and WebDAV are configuration-only; no file-service runtime, listing or write access is enabled. Existing CDN delivery remains read-only.

Stage 8D–8F adds [secure directory scopes, controlled mutations and anonymous atomic writes](docs/stage-8-storage-engine.md) on schema 15. File service protocols remain unavailable until their respective implementation phases; the CDN reader remains read-only.


Stage 8G–8I implements the [shared transfer manager and durable quota/recovery engine](docs/stage-8-transfer-manager.md). Stage 8J–8L enables [HTTPS file services](docs/stage-8-https.md), 8M–8O [SFTP](docs/stage-8-sftp.md), and 8P–8R [bounded WebDAV](docs/stage-8-webdav.md). Stage 8S–8U adds [CDN publication coherence and diagnostics](docs/stage-8-coherence.md).

Stage 8V–8X completes the [typed File Services console and deployment acceptance checklist](docs/stage-8-console.md) on schema **15**. File services require explicit deployment opt-in and approved roots; the existing CDN remains read-only. Both CI workflows and actual LXC acceptance are separate verification gates.


Stage 9A–9C: [execution placement contracts, revisioned worker-group configuration, schema 16 and common executor interface](docs/stage-9-foundation.md). All existing execution remains embedded; worker metadata and drafts are configuration-only until later checkpoints. Stage 8 passed both CI workflows at `85acf5f`.

Stage 9D–9F: [local IPC, worker registration and revision-pinned snapshots](docs/stage-9-ipc.md). Schema 16 is unchanged; existing deployments continue to execute embedded Fluxes.

Stage 9G–9I: [shared/dedicated worker process lifecycle](docs/stage-9-workers.md). Schema 16 and default embedded deployment are unchanged; worker catalogs and process supervision remain internal until cross-process execution admission is implemented.

Stage 9J–9L: [authenticated worker dispatch and placement reconciliation](docs/stage-9-dispatch.md). Restricted static Direct Handler execution is internally opt-in; default embedded deployment and schema 16 are unchanged.

Stage 9M–9O: [process-separated TCP ingress, ownership reconciliation and listener recovery](docs/stage-9-ingress.md). Linux internal opt-in only; Core retains TLS, authorization and dispatch. Default deployment and schema 16 remain unchanged.

Stage 9P–9R: [live worker revocation, Core cache ownership and resource/transfer boundaries](docs/stage-9-boundaries.md). Schema 16 and default deployment are unchanged; only dependency-free static worker execution is supported. 9S–9U adds the typed worker console and diagnostics.

Stage 9S–9U: [typed worker groups, Flux placement and operational diagnostics](docs/stage-9-console.md). Schema 16 and default embedded deployment remain unchanged; 9V–9X completes native integration and acceptance.
Stage 9V–9X: [native process placement opt-in, coordinated shutdown/update and deployment acceptance](docs/stage-9-deployment.md). Stage 9 implementation is complete on schema 16; final CI and real LXC verification remain separate gates. Existing installations stay embedded unless the operator enables independent placement.

Stage 10A–10C: [software registry metadata, schema 17, scoped authorization and configuration contracts](docs/stage-10-foundation.md). No acquisition, publication, deployment or external execution is enabled; existing CONFLUX self-update control remains separate.

Stage 10D–10F: [bounded release discovery and immutable release observations](docs/stage-10-discovery.md). GitHub, generic manifest, explicit HTTPS and manual metadata are supported on schema 17; no artifact acquisition or application execution.

Stage 10G–10I: [secure artifact acquisition, durable jobs and verification](docs/stage-10-acquisition.md), on schema 17. Linux acquisition is explicit opt-in; no distribution or external execution is enabled.

Stage 10J–10L: [private artifact distribution and retention](docs/stage-10-distribution.md). Stage 10M–10O: [host deployment plans and inactive ELF staging](docs/stage-10-deployment.md). Stage 10P–10R: [external lifecycle and signed rollback receipts](docs/stage-10-lifecycle.md). Stage 10S–10U: [host-pinned automation and diagnostics](docs/stage-10-automation.md).

Stage 10V–10X: [Software Management console, signed companion tools and native acceptance](docs/stage-10-console.md). Schema **17** unchanged. External software lifecycle is separate from the independent CONFLUX Update Manager; native host provisioning, acquisition/planning and timer activation are explicitly opt-in. Both CI workflows and actual LXC validation are separate gates.


Stage 11A–11C: [Network service configuration foundation](docs/stage-11-foundation.md) on schema **18**. Typed TCP/UDP/Forward Proxy drafts, network endpoints, destination policies and protocol-aware listener metadata are configuration-only. No new service sockets, DNS resolution, destinations or execution are enabled; existing services retain their current behavior. 11D–11F introduces TCP execution.


Stage 11D–11F: [Embedded TCP Proxy](docs/stage-11-tcp.md) on schema 18. Deployment-approved TCP listeners, exact-revision destination transport, bounded bidirectional forwarding, TLS modes and source/mTLS admission are executable. UDP Relay and HTTP Forward Proxy remain unavailable.

Stage 11G–11U: [UDP relay](docs/stage-11-udp.md), [mTLS Forward Proxy and CONNECT](docs/stage-11-forward.md), [correlated policy and optional SOCKS5](docs/stage-11-routing.md), [ingress placement and budgets](docs/stage-11-placement.md), and [network security](docs/stage-11-security.md) are implemented on schema 19.

Stage 11V–11X: [Typed network console, native deployment and acceptance](docs/stage-11-console.md). Stage 11 implementation is complete; both CI workflows and real LXC acceptance remain separate verification gates. Network binds are opt-in, embedded Flux execution remains the default, and no additional privileges are introduced.


Stage 12A–12X completes Blueprint contracts, local Blueprint deployment, Git snapshots/reconciliation, topology, scoped remote agents and [signed agent provisioning and acceptance](docs/stage-12-acceptance.md) on schema 26. Remote execution is limited to explicitly leased static Direct Handlers; no autonomous failover or Git application.


Stage 13A–13C: [Performance baseline, synthetic workload benchmarks and offline profiling](docs/stage-13-performance.md) on unchanged schema 26. CI validates fixture correctness; repeated target-LXC baselines and production readiness remain separate acceptance gates.


Stage 13D–13F: [Bounded streaming, timer, CDN cache and SQLite query optimizations](docs/stage-13-optimization.md) on unchanged schema 26. Scoped upstream snapshots and durability/authorization fences remain unchanged. Target LXC performance acceptance remains pending.


Stage 13G–13I: [Central metrics, latency/resource observations and protected health aggregation](docs/stage-13-observability.md) on unchanged schema 26. No new listener or background collector; the updater probe is unchanged.

Stage 13J–13L: [Structured lifecycle logs, opt-in HTTP/Flux and pipeline tracing, filtered bounded diagnostic history and export](docs/stage-13-logging.md) on unchanged schema 26. Existing security audit, updater probe and deployment defaults remain separate.

Stage 13M–13O: [Shared-deadline shutdown, conservative runtime recovery and overload protection](docs/stage-13-reliability.md) on schema 26. Authorization and deployment opt-ins remain unchanged; target LXC stress and stop-time acceptance are required.

Stage 13P–13R: [Local maintenance, verified backups and staged recovery](docs/stage-13-maintenance.md) on schema 26.

Stage 13S–13U: [Security boundary hardening and dependency audit](docs/stage-13-security.md).

Stage 13V–13X: [Consolidated Operations, mixed-load and recovery fixtures, and release acceptance](docs/stage-13-acceptance.md). Target LXC acceptance and signed release remain separate checkpoints.

Stage 13Y: [Versioned standalone migration foundation and strict fresh installation](docs/stage-13-migration.md), schema 26 unchanged. Legacy update orchestration remains active until 13Z; this checkpoint is not a deployment release.

Stage 13Z: [Signed migration protocol and stopped database activation](docs/stage-13-update-orchestration.md), unchanged schema 26. CI and 13AA updater transition required before deployment.

Stage 13AA: [Secure independent updater replacement and v0.0.5 bridge](docs/stage-13-updater-self-update.md), unchanged schema 26. CI and real LXC acceptance required before release/deployment.

Stage 13AB: [Signed native Fresh/Reinstall/Upgrade, administrator setup and lifecycle recovery acceptance](docs/stage-13-installation-modes.md). Schema 26 unchanged; CI and target-LXC acceptance are separate release gates.

Stage 14A–14X: [Optional native QUIC/HTTP/3 for embedded loopback ingress and scoped HTTPS upstreams](docs/stage-14-http3.md), schema 26. Existing service adapters and caches are shared; features remain off by default. Target LXC validation and signed release are separate acceptance gates.
