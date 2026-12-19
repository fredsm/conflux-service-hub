# Stage 9P–9R — Live revocation and Core-owned resources

Schema 16 is unchanged. Only the dependency-free static Direct Handler
worker capability from 9J–9L is executable; deployment activation remains
internal opt-in. Embedded services and independent ingress retain their
existing lifecycle and admission behavior.

## 9P — Live worker revocation

Core's admission transaction identifies a worker placement. The service
listener attaches a synchronous, exact-Flux/revision authorization callback
to its local request context, bound to the exact admitted route, method and path. The callback repeats the original live listener
and TLS generation, route, method, credential, client policy, desired revision
and worker-group admission, using the original credential hash or TLS state.
It rejects any changed admission result or unavailable registry. Credentials
and the callback never enter IPC; the hash is cleared on request return.

The supervisor requires this guard for every production worker dispatch.
The authenticated exchange checks before contacting the child, before
committing validated response headers, before each at-most-32-KiB body write,
and on completion. A denial before commitment returns service unavailable;
after commitment Core aborts the response without fallback, retry, or
substituting a status. The child lifetime and existing timeout still bound
IPC. Revocation is checked at these synchronous boundaries, not a guarantee
that already-transmitted bytes can be recalled or that a blocked network
write stops immediately.

## 9Q — Cache coordination and ownership

Core remains the sole owner of the Stage 7 CDN cache registry, global budget,
local publication epoch and purge operation. Independent ingress only hands
Core a TCP connection. Worker response headers cannot establish an
authoritative cache object: guarded exchange forces `Cache-Control: no-store`.
CDN purge authorization checks the exact desired embedded revision before
allowing the existing exact observed-revision purge. It cannot fall back to
an earlier embedded instance when desired placement is nonembedded.

A process-local worker cache would bypass the existing publication fence,
quota and cache budgets. CDN worker activation therefore remains explicitly
unavailable rather than introducing an incoherent second cache. Stage 8's
atomic publication hook still invalidates all Core local cache generations;
remote cache entries and active reader lifetime retain their existing semantics.

## 9R — Resource and transfer boundary

Worker request binding now creates a distinct synthetic execution lease.
Static Direct Handler can consume that lease locally, but Core resource
adapters require an embedded Core lease: upstream, CDN cache/source access,
storage, HTTPS File Service and WebDAV. Worker leases cannot inherit Core
file admission, worker admission callback, or the CDN object mapping grant.
Vault-backed pipelines, credentials, storage and file-transfer capabilities
are not added to the child. Static worker activation continues to reject
resource/secret/policy/pipeline references and all other Flux types, including
CDN, SFTP, WebDAV and HTTPS File Service.

Core retains a single transfer manager, durable quotas, storage grants,
atomic publication and recovery. There is no cross-process transfer ledger,
cache broker or delegated resource authority in this checkpoint. Such
capabilities require a future authenticated operation-specific protocol,
revocable grants and shared resource accounting; existing embedded services
are unaffected.

## Verification

Tests cover a real TLS listener credential revocation, guard failure before headers, mid-stream revocation, a real group
revision revocation between dispatch and response, missing guard, no-store
enforcement, worker versus Core lease provenance, stale/nonembedded CDN
purge denial and unsupported worker types. Both Foundation and Native
Deployment CI remain required. 9S–9U adds the typed console and diagnostics.
