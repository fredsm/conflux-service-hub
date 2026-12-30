# Stage 14A–C: HTTP/3 foundation (schema 26)

This checkpoint is planning and compatibility only. The service plane remains
HTTP/1.1 over TCP; the current native HTTPS implementation intentionally
disables HTTP/2. No QUIC listener, UDP socket, client, background goroutine,
HTTP upgrade advertisement, firewall rule, new daemon or database migration
is introduced. Management, updater, agent and existing TCP/UDP Fluxes are
unchanged.

## 14A — library and compatibility baseline

Select the pure-Go MIT-licensed `github.com/quic-go/quic-go` v0.67.0 as the
pinned **candidate**. Its [module manifest](https://github.com/quic-go/quic-go/blob/v0.67.0/go.mod)
requires Go 1.26.0; Conflux uses 1.26.12. The upstream
[security advisories](https://github.com/quic-go/quic-go/security/advisories)
include QPACK header and trailer expansion exhaustion, with the latter
fixed in v0.59.1. Candidate selection is not a certification; check current
advisories and the resolved graph again before production integration and
release. Do not enable experimental congestion control or extensions.
The isolated CI probe resolves the exact candidate using the local Go
toolchain, verifies modules and compiles its HTTP/3 client/server API
without opening a network socket. The production go.mod is unchanged,
so disabled installations gain no library footprint. Full interoperability,
transitive dependency review, vulnerability scanning and native builds with
the actual library are subsequent runtime gates.

## 14B — prospective transport policy

- Inbound empty/TCP preserves existing HTTP/HTTPS; dual TCP+QUIC and QUIC-only
  require HTTPS, a server certificate profile, a concrete canonical approved
  address and a nonprivileged port. Both transports use the same address/port
  and eventual route/identity policy; not a raw UDP Relay.
- Outbound empty/conventional preserves the existing client. Prefer-H3 and
  require-H3 require a registered HTTPS origin and explicit outbound opt-in.
  No arbitrary Alt-Svc, proxy, origin, redirect, trust or certificate bypass.
  Prefer-H3 may eventually fall back only before transmission and never on
  identity or policy failures; require-H3 never downgrades.
- HTTP3TLS derives an isolated TLS 1.3 / h3 ALPN snapshot from the existing
  validated TLS material, preserving SNI/peer verification and mTLS settings,
  rejecting alternate dynamic configurations and disabling session tickets.
  Actual QUIC must explicitly disable early data and datagrams; no implicit
  library defaults. Verify path migration, address validation, resource caps,
  request replay behavior and lifetime before enabling.

## 14C — deployment boundaries and persistence

The pure planning parser accepts only empty/false/true for independent inbound
and outbound opt-ins. Inbound requires an exact comma-separated root-approved
UDP bind list; no wildcard, link-local, scoped, mapped or privileged addresses,
and at most 32 entries. It validates TCP and UDP namespaces independently,
checks other desired and deployment reservations, reserves protected endpoints
in both namespaces, and rejects HTTP/3 with independent ingress placement
(no silent fallback to embedded ingress). Caller supplies all occupied binds,
excluding only this listener's own reservation. It does not replace the
existing store, TLS/Vault, network or runtime checks.

Modes and deployment approvals are **not yet persisted or hooked into
startup or management**. The existing closed registry JSON contract remains
unchanged. This prevents older schema-26 Core builds or other registry consumers
from silently ignoring an H3-only / require-H3 policy. Before enabling
persistence, audit all read/write/import/rollback paths and prove safe behavior
on older binaries; otherwise require a separately approved schema bump before
exposing the new settings. Existing empty-mode records retain byte-identical
JSON. No new environment keys are advertised at this checkpoint.

Next 14D–F: integrate a bounded native listener into the existing data-plane
manager, with explicit capability and placement checks and generation fencing;
keep all activation opt-in. Do not expose live transport selection until
the safety and persistence gates are met. Both CI workflows are required
at each checkpoint.

## 14D–F — native integration preview

The preceding 14A–C requirements remain the general production gates. This
checkpoint pins quic-go v0.67.0 in the Core module; its isolated compatibility
check passed in 14A–C and the library is now compiled and exercised by the
regular Go and native CI jobs. The production binary includes the library
even when off; no new process, UDP socket, transport object, timer or runtime
goroutine is created unless the local preview is explicitly requested.

For local integration testing only, the root-owned Core deployment environment
can set `CONFLUX_HTTP3_PREVIEW=edge=127.0.0.1:19443` (the ID and address must
match an existing registered HTTPS listener with a validated certificate).
IPv6 loopback is also supported; up to four exact nonprivileged, distinct
ID/address pairs can be comma-separated. No changes to management ingress,
updater, agents, existing TCP/UDP Fluxes, Nginx or firewall configuration.
No Alt-Svc announcement. No QUIC-only, public bind, outbound HTTP/3, registry
transport settings or UI selection yet. Do not deploy this preview as a
public edge.

The manager opens both TCP and UDP before serving either, rejects a conflict
with protected endpoints, other desired binds or deployment UDP reservations,
and rejects independent ingress placement (no owner fallback). The preview
ID/address fence is checked on each reconciliation, with no silent TCP-only
fallback if requested and invalid. An unexpected acceptor exit terminates
both transports; generation changes retire both; normal shutdown attempts
to drain both within the existing shared deadline and then closes the
caller-owned QUIC transport and UDP socket. The observed status exposes
`http_transport: tcp-quic` only while the pair is running.

The existing Vault TLS snapshot and synchronous generation guard are reused
with TLS 1.3, h3 ALPN and no resumption. A native handshake (not early listen),
Retry verification, loopback-only request admission, conservative stream and
receive-window caps, shared source/session and HTTP request budgets, and
per-request stream deadlines are required. The library advertises extended
CONNECT internally in this version; the handler rejects CONNECT, and
datagrams and 0-RTT are explicitly disabled. The existing request handler
receives the real TLS connection state; it owns canonical host/path, identity,
scope, Vault, route, Flux revision, response and streaming policies exactly
as it does for TCP. No alternate authorization or routing implementation.

The end-to-end fixture exercises real HTTP/3 alongside HTTP/1.1, UDP conflict
rollback, authenticated routing, credential and certificate revocation,
stale listener generation rejection, streamed uploads, shutdown socket
release and restart without opt-in. Full public-ingress hardening, packet
admission and path migration enforcement, performance and real LXC validation
remain later gates. The existing closed registry JSON contract and database
schema 26 are untouched; rollback/persistence compatibility is still required
before any production QUIC-only/require-H3 option is exposed.

## 14G–I — identity, bounded admission and peer-path fencing

The loopback-only preview now independently requires the existing Vault-backed
certificate/SNI snapshot and exact registered client authentication mode.
Completed handshakes must negotiate TLS 1.3/h3 without resumption or early
data; mTLS must have a verified leaf. Existing enrollment, revocation, scope,
and generation checks remain authoritative for each request. CONNECT,
datagrams and partial-delivery stream resets remain disallowed.

Before QUIC parsing, a fixed-size packet reader enforces 4,000 datagrams per
second per enabled listener and the existing shared global/source packet
budget (default 20,000/2,000 per second). Verified handshakes reserve the
existing shared handshake, session and memory budgets; the per-listener
connection cap is 16 and per-connection request cap is 8. All reservations
are released on completed handshake, failure or connection closure as
appropriate. Diagnostics count packet, path, handshake and request rejections.
No new timers, buffers or gates are allocated for disabled preview listeners.

The pinned library does not expose a supported server-side switch to disable
all migration. Short-header traffic to/from an unadmitted address/port is
dropped, and each admitted connection is pinned to its verified initial
endpoint. Request and streaming checks and one bounded periodic monitor per
listener terminate a connection if its live endpoint changes. An already
admitted tuple can pass the packet filter, so this is not an atomic wire-level
migration prohibition. The generic packet wrapper intentionally disables raw
socket/OOB/batch optimizations to ensure all receive packets pass admission.
Performance, public ingress, complete migration guarantees and target LXC
acceptance remain gated; do not expose this preview publicly.

The closed registry contract, schema 26, independent ingress, reverse proxy
and existing transports are unchanged. Both CI workflows must pass before
outbound transport work.

## 14J–L — optional scoped outbound HTTP/3

The root-owned deployment environment can explicitly select up to 16
registered HTTPS upstream IDs, e.g.
`CONFLUX_HTTP3_UPSTREAM_PREVIEW=cdn-origin=prefer-h3,strict-origin=require-h3`.
An unselected upstream uses its original TCP client. No persisted fields,
database migrations, UI changes, default activation, or inbound approval
are introduced. An explicit selected HTTP origin fails closed; selection
does not grant egress, credentials, or a new destination. Direct upstream,
HTTP proxy Flux, and remote CDN source snapshots use the existing
transactional store validation and credential wrappers. No updater, agents
or unrelated HTTP clients use this preview.

Each request gets the existing fresh Vault/registry snapshot and validates
all DNS answers using the existing Egress policy (including protected
addresses). QUIC dials one approved numeric IP on a connected UDP socket;
the kernel and PacketConn fence restrict both directions to that tuple.
TLS 1.3, verified origin hostname and chain, client certificates when
configured, h3 ALPN, no resumption/early data/datagrams, conservative
windows, no redirect following, no environment proxy or Alt-Svc.
There is no cross-request pooling yet: reusing a connection would need
safe revision, credential, trust, egress and DNS invalidation. Use one
connection per request, no HTTP/3 automatic reconnect/replay. At most 16
outbound preview connections share existing session, memory, setup and
handshake budgets. Header timeout is separate from streaming; request
cancellation, response completion/close, peer close and Core shutdown
release resources. Diagnostics expose H3 attempts, responses, fallback
and failures without destination or secret details.

Prefer-H3 may fall back to the existing origin-scoped verified TCP
transport only for bodyless GET/HEAD after a pre-request QUIC handshake
timeout or connection refusal **without any received UDP packet**. DNS,
egress, identity, cancellation, budget, peer response and post-handshake
failures never trigger fallback. Require-H3 never falls back. The TCP
fallback independently revalidates DNS/egress using its existing policy.
Older Core releases do not recognize this deployment preview variable;
do not rely on require-H3 across rollback to an older Core. Persistent
policy and backward compatibility remain future gates.

Tests cover actual local HTTPS/HTTP3 selection, streaming, protected
destinations, TLS failure, strict mode and pre-request fallback. Public
inbound remains gated; production performance and target LXC validation
remain required. Schema 26 is unchanged.

## 14M–O — bounded connection reuse, per-stream lifecycle and accounting

Correct 14J–L CI: quic-go can return either a handshake timeout or an
idle timeout while establishing a connection. Prefer-H3 recognizes both
only at the pre-request dial boundary, with no received peer datagrams
and only for a bodyless GET or HEAD. No broader network error fallback.

For opt-in outbound upstreams the manager now owns a bounded connection
cache (16 connections total, eight concurrent streams per cached
connection, ten-second idle retirement, one-minute maximum reuse age).
Every request still acquires a fresh authorized Vault/registry snapshot
and resolves **all** DNS answers before reuse. Exact scope includes
upstream ID, trusted direct/proxy/CDN context and Flux revision/source,
upstream and dependent certificate/trust revisions, selected numeric
peer, origin, client certificate chain fingerprint, current root pool
and egress/protected address policy. Recheck the server leaf, chain,
hostname and validity period at reuse. No pooling between unrelated
contexts, no reuse across changed scope; old active streams can finish
but retired connections admit no new streams. Concurrent first dials
may race; only one connection per scope is cached and excess connections
retire after the initiating stream. The global connection limit still
applies. There is no automatic replay after transmission.

Each outbound stream owns a separate request context, header timeout and
30-second progress idle watchdog. Cancellation closes that request
stream rather than its siblings. Existing proxy/CDN adapter upload and
download byte/idle policies remain authoritative; no extra global total
body limit is imposed on trusted direct clients. QUIC flow-control
windows, header caps and the existing streaming readers bound buffering.
The pool drains idle entries and waits for active streams until Core's
shutdown deadline, then cancels remaining work. Existing ingress retains
its independent stream deadlines and request authorization.

QUIC connections and admitted inbound/outbound streams reserve the
existing shared network session/buffer budget alongside TCP/UDP relays;
handshake/setup budgets remain connection-scoped. TCP HTTPS and H3 also
share the previously existing HTTP request gate; conventional HTTP is
not subjected to a new admission limit when preview is disabled. Resource
reservations are accounting weights, not OS heap guarantees. Counters
expose connection creation, reuse and saturation. No additional worker
or persisted data, no opt-in change, no schema change. Tests exercise
multiplexing while one stream is active, revision/scope fencing,
shutdown accounting, idle cancellation, fallback and real registered
service-plane reuse. Public ingress and deployment/production acceptance
remain gated.

## 14P–R — CDN transport parity and native validation

CDN local, mounted, remote and hybrid delivery share the existing Core
route admission and CDN implementation. No QUIC-specific CDN process,
duplicate cache, new storage root or registry schema change is needed.
For HTTP/3, even bodyless GET/HEAD are represented as a request stream.
After normal authentication and Flux concurrency admission, prove EOF
with a one-byte probe and a bounded two-second (or shorter request)
read deadline before any source/cache operation. A positive length,
actual payload, malformed framing, trailers, timeout or failed deadline
is rejected; do not trust Content-Length zero or omission alone. Normalize
the confirmed empty request to NoBody. An unwanted H3 body affects only
its stream, not the TCP path or other multiplexed clients.

The hybrid source order, revision fencing and no-fallback-on-denial
semantics remain unchanged. A registered HTTPS remote origin explicitly
selected for H3 uses the existing scoped outbound QUIC path; an
unselected origin stays conventional even when the incoming request is
HTTP/3. Cache entries retain the existing Flux/source/cache revisions,
object path and representation identity; neither request transport nor
origin transport introduces a separate cache namespace. Existing custom
trust, client identity, authentication, private/no-store and unsupported
Vary restrictions remain enforced. No Alt-Svc advertisement.

New native Core integration tests run real TCP HTTPS and QUIC/H3 ingress
with the same admitted CDN instance, actual H3 and conventional origins,
and an isolated test-only system trust bundle so remote cache eligibility
is tested without relaxing the custom-trust policy or changing host trust.
Coverage includes local/mounted storage, missing mount and symlink denial,
GET/HEAD and validators, >5 GiB sparse PMTiles offsets (not allocating a
5 GiB file), bounded streamed bodies, shared whole-object and overlapping
segmented-range cache hits across both incoming transports, strong HEAD
revalidation, origin failure and revision fencing. The native workflow
provisions a disposable tmpfs mount in the runner only and unmounts it
after the test. The regular Linux unit suite tests the missing-mount
fence without requiring mount privileges. Target LXC mount interop and
public ingress remain separate deployment gates; no production mode or
schema change.

## 14S–U — existing HTTP services and Connectivity console

HTTP proxy, API Relay, direct/static and processing Fluxes retain their
existing Core admission, pinned pipelines, scoped Vault credentials,
stream limits and outbound selection. No separate QUIC adapters. The
HTTP/3 response path does not emit TCP Connection: close instructions.
Static endpoints confirm a bodyless stream before producing output; a
known-length streaming proxy validates the real stream end before handing
the last bytes to its upstream transport. Unknown-length streaming proxy
requests remain bounded by the existing adapter; strict fallback cannot
replay a body-bearing stream.

HTTPS File Service and WebDAV retain the same transfer manager, storage
grants, credential rechecks, quotas, unpublished staging and cache
invalidation. HTTP/3 may omit Content-Length on empty requests; verify
EOF under a two-second (or shorter adapter idle/total) deadline, then normalize only a truly
empty body. Nonempty fixed-length operations still require a declared
length. A fixed-length stream reader verifies the actual EOF and Core
trailer guard before handing the final bytes to the storage consumer.
No whole-file buffering or additional background tasks. TCP framing and
existing file/WebDAV policies are unchanged.

Real Core integration fixtures cover TCP and H3 ingress, H3-selected
and conventional upstreams, scoped relay credentials, request/response
and direct pipelines, streaming proxy, static GET/HEAD, original file
service and WebDAV tests under both transports, large transfers, empty
files, cancellation and existing CDN invalidation/security tests. A
canceled partial upload must not publish an object.

The existing protected Connectivity diagnostics response now contains a
bounded read-only snapshot of root-owned HTTP/3 selections and policy
limits. The existing listeners, upstream resources and diagnostics views
differentiate selected preference from observed listener transport,
including stale/unavailable status; trust and fallback policies and
aggregate response/fallback counters are visible. A configuration check
does not dial the network. No TLS secrets or per-origin negotiated
version history are collected, no additional polling on inactive screens,
no separate QUIC tool, no UI mutation of preview settings or public
ingress. Older Core status is shown as not reported. Schema 26 is
unchanged; no new registry fields or environment variables. Public
ingress, detailed metrics, production load and real LXC acceptance remain
gated. Both CI workflows are required before 14V–X.
