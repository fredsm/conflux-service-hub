# Stage 11D–11F — Embedded TCP Proxy

Schema **18** is unchanged. TCP Proxy is available only when the operator
explicitly approves its listening addresses at Core startup. UDP Relay and
HTTP Forward Proxy remain configuration-only. Existing HTTP and independent
ingress ownership and worker capabilities are unchanged.

## 11D — scoped TCP transport

A TCP dialer is created from the exact desired Flux revision, listener
generation, registered endpoint and destination policy in a consistent
transaction. The caller cannot specify a different destination. It resolves
all DNS answers under the same connect deadline, checks every numeric answer
with the existing egress library and dials numeric addresses only. Management,
readiness, SFTP and enabled service bind addresses are protected; loopback
requires explicit policy approval. TLS origination uses the endpoint host
for mandatory native certificate verification and existing trust/client
certificate profiles. TLS resumption and HTTP-specific ALPN are disabled.
No environment proxy, redirection, or stream replay is introduced.

## 11E — bounded stream forwarding

Two bounded 32 KiB copy loops preserve duplex semantics. EOF half-closes the
opposite writer; a non-EOF error, idle timeout, duration limit, byte budget
exhaustion or cancellation closes both sockets. The per-session byte budget
is shared by both directions and charged before sending; an over-budget
chunk is not sent. Activity is successful byte forwarding. No traffic is
buffered in SQLite; connection counters and transmitted byte totals are
process-local. Each listener and Flux has its configured session limit;
an initial Core-wide 256 TCP session/handshake bound also applies. Full
shared network resource accounting follows 11R.

## 11F — activation and TLS modes

On a native installation add an exact, concrete nonprivileged address to
the root-controlled environment, for example:

    CONFLUX_TCP_BINDS=192.168.1.20:19000

This is the explicit deployment opt-in, default empty. A comma-separated
list allows up to 16 exact TCP addresses. Conflicts with management,
readiness, approved SFTP or configured HTTP listeners fail startup instead
of displacing another service. Management cannot add deployment reservations.
Restart Core after changing the environment. The same setting may be supplied
as the trusted startup --tcp-binds flag. No new capability, privileged
process, firewall alteration, or independent worker is required.

Follow the [11A–11C examples](stage-11-foundation.md) to register the listener,
endpoint and destination policy, and save a typed TCP Proxy draft. Use an
approved listener address. Enable the listener through the existing revisioned
connectivity API and activate the enabled Flux draft. Both must be enabled,
the exact revision must be observed running, and all references/transport
must validate for the manager to bind. A disabled Flux can be saved even if
the deployment opt-in is removed. Changing an active listener, Flux revision,
endpoint, destination policy or TLS generation retires existing sessions;
there is no connection migration. Listener status distinguishes observed
socket readiness from Flux lifecycle status.

Mode | Listener certificate | Endpoint tls
---|---|---
plain | none | false
passthrough | none | false
terminate | server profile | false
originate | none | true
bridge | server profile | true

TLS passthrough is opaque fixed-destination forwarding, not SNI routing.
In TLS termination or bridging, optionally configure a custom client trust
profile. A verified client certificate must be enrolled, enabled, unexpired,
unrevoked and granted exact scope `flux:<id>/connect`. A client allow policy
uses action connect and method TCP_CONNECT (or no methods for that scope).
TCP_CONNECT is not an HTTP method and cannot authorize HTTP requests.
Existing HTTP read/write/invoke grants do not authorize TCP. Without client
trust, source CIDRs are the explicit network admission boundary, **not**
authenticated machine identity; use private interfaces and firewall rules.
No HTTP credential parser or unauthenticated arbitrary routing is added.

All TCP connections are Core-owned, even when Stage 9 independent HTTP ingress
is enabled. Per-connection admission checks the live generation and source
before dial; a check after dial prevents forwarding on a stale grant. A
two-second periodic guard rechecks generation, client identity and policy
during established sessions, including while idle. Checks have bounded
timeouts and denial closes both sockets; bytes already transmitted cannot
be recalled. Core shutdown cancels TCP sessions and waits for cleanup.

Both CI workflows and real LXC acceptance are required. For same-schema
rollback to 11A–11C, disable TCP Fluxes/listeners and remove new connect
policy rules/credentials before using the older binary; do not assume it
understands enabled TCP listeners. Full typed network editors remain 11V.

## Verification

Tests include real TCP duplex/half-close, idle and byte ceiling, DNS mixed
answer and protected-address rejection, verified outbound TLS, dedicated
TCP authorization selector, and embedded Core activation/disable with plain and mTLS termination against a
real TCP echo destination. Native deployment CI remains the upgrade gate.
11G–11I introduces UDP; 11J–11L introduces Forward Proxy / CONNECT.
