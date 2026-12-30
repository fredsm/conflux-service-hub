# Development roadmap
Stages are implementation gates, not claims of completion.

| Stage | Scope | Exit gate |
|---|---|---|
| 0 | Identity, architecture, model and bootstrap | Build/test, review contracts |
| 1 | Core lifecycle, SQLite migrations, revisions, embedded executor | Restart/recovery and invalid-config tests |
| 2 | Native installer, systemd, release pipeline, independent updater | Install, upgrade, failed upgrade rollback in LXC |
| 3 | Management API and React UI, users, client identity, Vault, policy | Auth and privilege boundary tests |
| 4 | Resource registry, listeners, routes, TLS/mTLS | Listener conflicts and trust tests |
| 5 | HTTP reverse proxy, relay, stream passthrough | Streaming and upstream failure tests |
| 6 | Pipeline and mapping, direct processing, cryptography | Bounded payload and crypto interoperability tests |
| 7 | CDN, local/remote storage, cache | Range, path safety, cache isolation tests |
| 8 | SFTP, HTTPS upload, WebDAV, optional FTP/FTPS | Protocol and filesystem permission tests |
| 9 | Worker groups, dedicated execution, independent ingress | Core restart, worker crash and revocation tests |
| 10 | Software registry, releases, artifact distribution, deployment | Signature and rollback tests |
| 11 | TCP/UDP, forward proxy, optional transparent interception | Network lab and least-privilege tests |
| 12 | Blueprints, Git reconciliation, topology, remote agents | Drift, ownership and mTLS tests |
| 13 | Load testing, diagnostics, maintenance and hardening | Benchmark, recovery and security review |

CI gates: formatting, build, tests, race detection, vet; add fuzzing, dependency vulnerability scans, integration and release verification as modules arrive. No production claim until security and deployment gates pass.

Stage 3 checkpoints: 3A-3C security contracts, schema migration, local bootstrap and management API; 3D-3F users, sessions, permissions and audit; 3G-3I client identity, credentials and policy; 3J-3L Vault; 3M-3O Flux management and React UI; 3P-3R security UI, administration and deployment gates.

Stage 3J-3L: [Vault encryption, metadata administration and scoped internal references](stage-3-vault.md). Runtime secret injection and React screens remain later milestones.

Stage 3M-3R: [Flux management, embedded React console and native deployment gate](stage-3-console.md). CI and actual LXC acceptance are required before declaring Stage 3 fully verified.

Stage 4A-4C: [typed connectivity configuration, resource registry, listener and route validation, and protected management API](stage-4-connectivity.md) on schema 8. Socket binding, TLS/mTLS enforcement and live data-plane activation remain future checkpoints.

Stage 4D-4F: [certificate and trust profiles, Vault-backed TLS material, validation and version-pinned rotation](stage-4-tls.md) on schema 9. No service data-plane TLS or mTLS handshake is active yet.

Stage 4G-4I: [secure TLS/mTLS transport, client certificate credentials and explicit outbound egress](stage-4-transport.md) on schema 10.

Stage 4J-4L: [live service listener lifecycle, route authorization, revision-safe dispatch and reconciliation](stage-4-runtime.md) on schema 11. Stage 4M-4O will add connectivity management UI, diagnostics and integration/acceptance gates.

Stage 4M-4O: [connectivity console, listener activity, route preview, offline upstream validation and integration gates](stage-4-console.md). Stage 4 implementation is complete at this checkpoint; actual service Flux adapters begin in Stage 5. Native CI and real LXC acceptance are distinct gates.

Stage 5A-5C: [shared startup configuration, typed HTTP settings and scoped dependency preparation](stage-5-foundation.md). HTTP forwarding/relay and streaming remain subsequent checkpoints.

Stage 5D-5F: [functional HTTP Proxy and shared forwarding engine](stage-5-http-proxy.md) with path/query mapping and revision-scoped upstream transport. API Relay and credential injection follow in 5G-5I.


Stage 5G-5I: [API Relay, scoped upstream credentials and HTTP security](stage-5-relay-security.md). The HTTP Proxy and API Relay share the bounded forwarding engine. Extended streaming and independent idle deadlines are implemented in 5J-5L.


Stage 5J-5L: [HTTP streaming, resource limits, timeouts and cancellation](stage-5-streaming.md). Per-Flux byte and duration settings are enforced; streaming is opt-in. The next checkpoint completes observability, management configuration and Stage 5 acceptance.

Stage 5M-5O: [revision-scoped HTTP activity, typed management console and acceptance gates](stage-5-console.md). Stage 5 implementation is complete; final CI and actual LXC acceptance remain verification gates before deployment.

Stage 6A-6C: [pipeline contracts, schema-12 registry and bounded execution engine](stage-6-foundation.md). No new data-plane capability is enabled. Stage 6D-6F adds mapping and validation; 6G-6I HTTP and direct processing; 6J-6L cryptographic foundation; 6M-6O crypto integration and management contracts; 6P-6R console and acceptance.

Stage 6D-6F: [structured mapping, validation, conditional steps, content conversion](stage-6-mapping.md) on schema 12. The internal library is available for testing; production pipeline traffic and direct processing remain 6G-6I.

Stage 6G-6I: [HTTP request/response pipeline execution and local direct/transform Fluxes](stage-6-http-processing.md) on schema 12. Cryptography remains Stage 6J-6M; full pipeline management follows 6O-6P.

Stage 6J-6L: [bounded payload cryptography and executable unkeyed hashing](stage-6-cryptography.md) on schema 12. AES-GCM, HMAC and Ed25519 primitives are internal-only pending scoped Vault authorization and integration in 6M-6O.

Stage 6M-6O: [Vault-backed keyed processing, operation grants, durable encryption-use accounting and protected registry management](stage-6-vault-processing.md) on schema 13. Stage 6P-6R adds the Pipeline Builder, typed Vault grants, pinned Flux configuration and native acceptance on unchanged schema 13. Stage 6 implementation is complete pending both CI workflows.

Stage 7A-7C: [typed CDN configuration, schema-14 compatibility, cache policy registry and secure storage reader](stage-7-foundation.md). 7D-7F local/mounted CDN; 7G-7I remote and hybrid delivery; 7J-7L cache engine; 7M-7O range cache and lifecycle; 7P-7R shared storage, security and observability; 7S-7U console and acceptance. No CDN or cache execution is enabled at 7C.

Stage 7D-7F: [functional local/mounted CDN, range streaming and secure runtime integration](stage-7-local-cdn.md) on schema 14. 7G-7I adds remote and hybrid delivery; caches remain unavailable.

Stage 7G-7I: [remote origin delivery, bounded range streaming and ordered hybrid sources](stage-7-remote-cdn.md) on schema 14. Cache execution remains disabled until 7J-7L.

Stage 7J-7L: [whole-object cache engine, freshness, and CDN population](stage-7-cache.md) on schema 14. Range caching, revalidation and advanced lifecycle management remain subsequent checkpoints.

Stage 7M–7O: [disk segment caching, strong-validator revalidation and protected cache lifecycle controls](stage-7-segments.md) on schema 14.

Stage 7P–7R: [shared read-scoped storage, admitted-path fencing and source diagnostics](stage-7-storage-service.md) on schema 14. Stage 8 write and listing operations require separate authorization and remain disabled.

Stage 7S–7U: [typed CDN and cache policy console, storage checks, deployment runbook and final acceptance gates](stage-7-console.md) on schema 14. Stage 7 implementation is complete; both CI workflows and actual LXC storage/mount acceptance remain verification gates. Stage 8 file-service writes are not enabled.


Stage 8A–8C: [file-share, operation-grant and transfer contracts, schema 15, typed draft validation](stage-8-foundation.md). HTTPS File Service, SFTP and WebDAV remain unavailable for activation. 8D–8F secure directory/mutation/atomic writer; 8G–8I transfers/quotas/recovery; 8J–8L HTTPS; 8M–8O SFTP; 8P–8R WebDAV; 8S–8U CDN coherence/security/observability; 8V–8X console and acceptance.


Stage 8D–8F: [descriptor-scoped directories, secure mutations and anonymous atomic writer](stage-8-storage-engine.md), on unchanged schema 15. Internal file scopes require deployment write approval, live operation guards and reservation callbacks. Core remains read-only; file-service protocols are unavailable. 8G–8I adds shared transfer management, durable quotas and recovery.

Stage 8G–8I: [shared transfer manager, durable quota and recovery](stage-8-transfer-manager.md) on schema 15.

Stage 8J–8L: [opt-in HTTPS File Service, scoped downloads, atomic uploads and resumable sessions](stage-8-https.md). SFTP, WebDAV, cache coherence and typed management editing remain later checkpoints.

Stage 8M–8O: [SFTP public-key authentication, Vault host identity and bounded file transfers](stage-8-sftp.md) on schema 15. Builds use the patched SSH/SFTP dependencies with Go 1.26. WebDAV and CDN coherence remain later checkpoints.

Stage 8P–8R: [bounded WebDAV discovery, shared atomic transfers and directory operations](stage-8-webdav.md) on schema 15. Full DAV locking, recursive mutations, COPY and dead properties are not advertised; cross-protocol coordination is required before enabling them. 8S–8U addresses CDN coherence, security and observability.

Stage 8S–8U: [shared publication cache fences, transactional scope checks, recovery and redacted diagnostics](stage-8-coherence.md) on schema 15. Full typed console and native deployment acceptance follow in 8V–8X.


Stage 8V–8X: [typed File Services console, SSH key management, quota/transfer diagnostics and native acceptance checklist](stage-8-console.md) on schema 15. Stage 8 implementation is complete pending both CI workflows and target LXC acceptance. File services remain deployment opt-in; Stage 7 CDN remains read-only.


Stage 9A–9C: [execution placement contracts, revisioned worker-group configuration, schema 16 and common executor interface](stage-9-foundation.md). All existing execution remains embedded; worker metadata and drafts are configuration-only until later checkpoints. Stage 8 passed both CI workflows at `85acf5f`.

Stage 9D–9F: [bounded Linux IPC, process-bound launch registration and scoped revision snapshots](stage-9-ipc.md) on schema 16. Worker execution and socket activation remain unavailable; 9G–9I addresses worker runtime and supervision.

Stage 9G–9I: [staged shared/dedicated worker runtime and supervised process lifecycle](stage-9-workers.md) on schema 16. Same-binary private bootstrap, bounded exact catalog, process reservations and cleanup are available to trusted internal callers only. Existing embedded placement remains active; 9J–9L adds dispatch and placement reconciliation.

Stage 9J–9L: [authenticated cross-process dispatch, bounded streaming and placement reconciliation](stage-9-dispatch.md) on schema 16. Explicit internal opt-in enables only dependency-free static Direct Handler worker placement. Default embedded execution remains unchanged; 9M–9O adds independent ingress and listener recovery.

Stage 9M–9O: [process-separated TCP ingress, ownership reconciliation and listener recovery](stage-9-ingress.md). Linux internal opt-in only; Core retains TLS, authorization and dispatch. Default deployment and schema 16 remain unchanged.

Stage 9P–9R: [live worker revocation, Core cache ownership and resource/transfer boundaries](stage-9-boundaries.md). Schema 16 and default deployment are unchanged; only dependency-free static worker execution is supported. 9S–9U adds the typed worker console and diagnostics.

Stage 9S–9U: [typed worker groups, Flux placement and operational diagnostics](stage-9-console.md). Schema 16 and default embedded deployment remain unchanged; 9V–9X completes native integration and acceptance.

Stage 9V–9X: [native process placement opt-in, coordinated updates and acceptance](stage-9-deployment.md). Core owns the same-binary worker and TCP acceptor children; deployment defaults stay embedded. Schema 16 is unchanged. OS sandboxing, enforceable per-group resource limits, delegated network/Vault/storage and broader worker execution remain future work.

Stage 10A–10C: [software registry foundation](stage-10-foundation.md) on schema 17. 10D–10F release providers and discovery; 10G–10I secure acquisition and verification; 10J–10L artifact repository/distribution; 10M–10O deployment targets/install adapters; 10P–10R lifecycle, health and rollback; 10S–10U automation, security and observability; 10V–10X typed console, deployment integration and acceptance. Metadata only at 10C; no external acquisition or execution.

Stage 10D–10F: [release providers and discovery](stage-10-discovery.md), unchanged schema 17. Revision-scoped GitHub/manifest discovery and explicit HTTPS/manual metadata observations are available. 10G–10I adds secure artifact acquisition and verification; distribution and external deployment remain disabled.

Stage 10G–10I: [protected acquisition and verification](stage-10-acquisition.md), unchanged schema 17. Opt-in Linux repository, bounded asynchronous downloads, sequential manual import, scoped digest/Ed25519 evidence and fail-closed recovery. 10J–10L adds private artifact distribution and retention.

Stage 10J–10L: [private publication, authorized HTTP artifact delivery and reference-aware retention](stage-10-distribution.md), unchanged schema 17. Dedicated machine-scoped HTTPS route; no generic CDN exposure, external installation or automatic pruning. 10M–10O adds deployment targets and installation adapters.

Stage 10M–10O: [host-provisioned targets, pinned deployment revisions and offline inactive ELF staging adapter](stage-10-deployment.md), unchanged schema 17. Core never invokes the installer; manual isolated host account execution only. 10P–10R adds lifecycle, health and rollback.

Stage 10P–10R: [durable external lifecycle requests, host-only activation and signed health/rollback receipts](stage-10-lifecycle.md), unchanged schema 17. Manual offline handoff, no Core root or systemd access; native lifecycle acceptance remains required. 10S–10U adds automation, security and observability.

Stage 10S–10U: [target-scoped approved-operation automation, live admission and software diagnostics](stage-10-automation.md), unchanged schema 17. Opt-in host pull remains separate from Core privileges, inactive artifact staging and self-updates. 10V–10X completes typed console, native integration and acceptance.

Stage 10V–10X: [typed Software Management console, separately signed native companion provisioning and acceptance](stage-10-console.md) on schema 17. Implementation concludes Stage 10 pending both CI workflows and real LXC acceptance. Core self-updates and external software activation remain separate; acquisition/planning and target timers are opt-in. Stage 11 follows.


Stage 11A–11C: [Network service configuration foundation](stage-11-foundation.md) on schema **18**. Typed TCP/UDP/Forward Proxy drafts, network endpoints, destination policies and protocol-aware listener metadata are configuration-only. No new service sockets, DNS resolution, destinations or execution are enabled; existing services retain their current behavior. 11D–11F introduces TCP execution.


Stage 11D–11F: [Embedded TCP Proxy](stage-11-tcp.md) on schema 18. Deployment-approved TCP listeners, exact-revision destination transport, bounded bidirectional forwarding, TLS modes and source/mTLS admission are executable. UDP Relay and HTTP Forward Proxy remained unavailable at that checkpoint.

Stage 11G–11I: [Embedded UDP Relay](stage-11-udp.md) on schema 18. Independently approved UDP listeners, scoped connected upstream transport, bounded per-source sessions, packet/byte/rate limits and generation-aware retirement. Forward Proxy remained unavailable at that checkpoint.

Stage 11J–11L: [HTTP Forward Proxy and CONNECT](stage-11-forward.md) on schema 18. Independently approved embedded mTLS proxy, allowlisted HTTP requests and opaque CONNECT, exact client and destination admission, bounded streaming, revocation and diagnostics. 11M–11O follows.

Stage 11M–11O: [Correlated routes, destination policy and optional mTLS SOCKS5 CONNECT](stage-11-routing.md) on schema 19 (compatibility marker only). Existing exact policies remain valid; deny precedence and route tuples apply to all network transports. SOCKS5 is a separately authorized TLS ALPN on the existing Forward Proxy, disabled by default. 11P–11R follows.

Stage 11P–11R: [Network execution placement, session supervision and shared resource budgets](stage-11-placement.md) on schema 19. Opt-in independent TCP ingress now supports TCP Proxy and Forward Proxy/SOCKS5 while Core retains TLS, policy and execution. UDP remains embedded; network session and destination setup capacity is centrally bounded. 11S–11U follows.

Stage 11S–11U: [Layered network admission, bounded source abuse controls and redacted diagnostics](stage-11-security.md) on schema 19. Shared Core-owned source/rate/session and TLS handshake budgets apply to the Stage 11 network services. UDP amplification denials and policy recheck/dial failures are counted separately. 11V–11X follows.

Stage 11V–11X: [Typed network service console, native deployment and acceptance](stage-11-console.md) on schema 19. Stage 11 implementation is complete pending both CI workflows and real LXC acceptance. Stage 12 follows.

Stage 12A–12C: [Blueprint contracts, schema-20 registry and protected management API](stage-12-foundation.md). Configuration-only; no deployment, Git synchronization, remote agent or runtime execution is enabled. 12D–12F follows.

Stage 12D–12F: [Portable Blueprints, resolution, deployment preview and create-only local instantiation](stage-12-deployment.md) on schema 21. Exclusive Flux ownership and atomic desired-state persistence; runtime activation remains independently observed. 12G–12I follows.

Stage 12G–12I: [Read-only GitHub repository sources, scoped credentials, immutable snapshots and explicit import](stage-12-git.md) on schema 22. No Git write-back, automatic refresh or deployment reconciliation. 12J–12L follows.


Stage 12J–12X completes [reconciliation](stage-12-reconciliation.md), [topology](stage-12-topology.md), [remote agents](stage-12-remote-agent.md) and [native acceptance](stage-12-acceptance.md) on schema 26.

Stage 13A–13C: [performance baseline and offline profiling](stage-13-performance.md), unchanged schema 26. Runtime optimization and production acceptance remain subsequent checkpoints.


Stage 13D–13F: [Bounded streaming, timer, CDN cache and SQLite query optimizations](stage-13-optimization.md) on unchanged schema 26. Scoped upstream snapshots and durability/authorization fences remain unchanged. Target LXC performance acceptance remains pending.


Stage 13G–13I: [Central metrics, latency/resource observations and protected health aggregation](stage-13-observability.md) on unchanged schema 26. No new listener or background collector; the updater probe is unchanged.


Stage 13J–13L: [Structured lifecycle logs, opt-in HTTP/Flux and pipeline tracing, filtered bounded diagnostic history and export](stage-13-logging.md) on unchanged schema 26. Existing security audit, updater probe and deployment defaults remain separate.

Stage 13M–13O: [Shared-deadline shutdown, conservative runtime recovery and overload protection](stage-13-reliability.md) on schema 26. Authorization and deployment opt-ins remain unchanged; target LXC stress and stop-time acceptance are required.

Stage 13P–13R: [Local SQLite diagnostics, verified operational backup and staged recovery, retention configuration and passive maintenance scheduling](stage-13-maintenance.md) on unchanged schema 26. Updater backup/rollback and native deployment privilege boundaries remain unchanged. Native recovery drill and target LXC acceptance remain pending.

Stage 13S–13U: [Security boundary hardening, dependency audit reporting and native privilege verification](stage-13-security.md) on schema 26. Browser, Vault, IPv6 egress and updater peer verification strengthened; no added systemd sandbox flags or new runtime services. Dependency triage and real LXC security acceptance remain pending.

Stage 13V–13X: [Consolidated Operations console, mixed-load and operational recovery fixtures, dependency release gate and LXC checklist](stage-13-acceptance.md). Schema 26 remains unchanged. Stage 13 implementation is complete pending CI and target-host acceptance; no signed release has been published by this checkpoint.

Stage 13Y: [Versioned standalone migrator, migration preservation and validation, fresh native installation](stage-13-migration.md). Schema 26 unchanged; legacy Core migration startup remains available pending 13Z. CI verification required before 13Z; secure updater replacement remains 13AA.

Stage 13Z: [Independent candidate migration orchestration and durable database promotion](stage-13-update-orchestration.md), unchanged schema 26. Both CI workflows and 13AA secure updater transition remain required before release.

Stage 13AA: [Signed updater versioning, one-shot replacement supervisor, rollback and v0.0.5 bridge](stage-13-updater-self-update.md), unchanged schema 26. CI and release/LXC acceptance remain gates.

Stage 13AB.1: [Native installation modes plan and secure first-administrator setup](stage-13-installation-modes.md), unchanged schema 26. Installer lifecycle and independent component repair are subsequent checkpoints; both CI workflows required.

Stage 13AB.2–3: signed native installer preflight, Fresh and Reinstall modes, persistent installation journal and archival/recovery on unchanged schema 26. Component-only Upgrade remains 13AB.4. Both CI workflows and target-host acceptance required.

Stage 13AB.4: signed independent local Core/migrator, updater, supervisor and all-component upgrades with persistent component backup/recovery and supervisor version identity, unchanged schema 26. Native CI and 13AB.5 acceptance required before signed release.

Stage 13AB.5: [Native signed lifecycle acceptance, interrupted-journal recovery fixtures and target-LXC checklist](stage-13-installation-modes.md#13ab5-release-and-interruption-acceptance), with independent supervisor release-version input and unchanged schema 26. Both CI workflows must pass before publishing the next signed release; target LXC acceptance remains separate.

Stage 13AC.1–2: [Signed component discovery and persistent combined upgrade backend](stage-13-component-update-plan.md) on schema 26. Existing UI/scheduled Core behavior remains unchanged; supervisor replacement local only. 13AC.3–5 complete UI, recovery/security fixtures and acceptance after both CI workflows.

Stage 13AC.3: [Update Manager recommended and advanced component selection, capability negotiation and combined progress](stage-13-component-update-plan.md#13ac3-update-manager) on schema 26. Both CI workflows required before recovery/security and native release acceptance.


Stage 13AC.4–5: [Fail-closed combined handoff recovery and native signed component acceptance](stage-13-component-update-plan.md#13ac5-native-release-acceptance) on schema 26. Recommended UI updates independently select Core/migrator and updater; supervisor remains local only. Both CI workflows and signed-release target LXC validation remain gates.

Stage 13AD: [Debian LXC migration namespace correction and fail-closed preflight](stage-13-component-update-plan.md#13ad-debian-lxc-migrator-sandbox-correction) on unchanged schema 26. Both CI workflows and target LXC upgrade acceptance required before closure.

Stage 14A–14C: [Optional HTTP/3 policy, TLS snapshots, deployment planning and isolated dependency compatibility](stage-14-http3.md), unchanged schema 26. No runtime activation or persisted transport modes. Both CI workflows required before 14D–14F.

Stage 14D–14F: [Native HTTP/3 integration preview, paired listener lifecycle and shared service admission](stage-14-http3.md#14df--native-integration-preview) on unchanged schema 26. Explicit loopback deployment opt-in only; public ingress, QUIC-only and outbound support remain gated. Both CI workflows required before 14G–14I.

Stage 14G–14I: [HTTP/3 preview identity, bounded admission and peer-path fencing](stage-14-http3.md#14gi--identity-bounded-admission-and-peer-path-fencing) on unchanged schema 26. Public ingress remains gated; both CI workflows required before 14J–14L.

Stage 14J–14L: [Scoped outbound HTTP/3 preview, bounded connections and fail-closed fallback](stage-14-http3.md#14jl--optional-scoped-outbound-http3) on unchanged schema 26. Explicit deployment opt-in for registered upstreams; both CI workflows before further production exposure.

Stage 14M–14O: [Bounded outbound connection reuse, independent stream lifetime and shared resource accounting](stage-14-http3.md#14mo--bounded-connection-reuse-per-stream-lifecycle-and-accounting) on unchanged schema 26. Preview only; both CI workflows required.

Stage 14P–14R: [CDN native HTTP/3 integration, hybrid origins and shared cache transport parity](stage-14-http3.md#14pr--cdn-transport-parity-and-native-validation) on unchanged schema 26. Preview only; both CI workflows required.
Stage 14S–14U: [HTTP proxy, relay, direct/pipeline, File Service and WebDAV compatibility; read-only Connectivity transport visibility](stage-14-http3.md#14su--existing-http-services-and-connectivity-console) on unchanged schema 26. Preview only; both CI workflows required before 14V–14X.

Stage 14V–14X: [Protocol diagnostics, bounded mixed TCP/HTTP3 and loss-recovery fixtures, native deployment and signed-release acceptance](stage-14-http3.md#14vx--diagnostics-mixed-load-validation-and-deployment-readiness), schema 26 unchanged. Implementation closes the optional preview stage; both CI workflows, target LXC acceptance and operator release gates remain required.
