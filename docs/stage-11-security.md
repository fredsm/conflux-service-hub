# Stage 11S–11U — Network security, abuse prevention and diagnostics

Schema 19 is unchanged. The new controls are process-local defense in depth
for the deployment-approved TCP Proxy, UDP Relay and Forward Proxy (HTTP,
CONNECT and optional TLS SOCKS5). Embedded and independent TCP ingress use
the same Core-owned gates. No management listener, ordinary HTTP Gateway,
worker privileges, firewall rules or native service units change.

## 11S — layered network admission

Core checks the actual accepted TCP peer against the listener source CIDRs
before allocating stream reservations or attempting TLS. No forwarded
headers, client-provided identity, source port or IPC metadata can override
the socket's peer. UDP retains its source-CIDR, datagram-size and aggregate
packet gates before applying the shared guard. TLS/mTLS, exact-generation
authorization, destination route/deny policies, protected-address checks,
numeric-peer verification, active rechecks and no-fallback owner behavior
remain mandatory. A separate process-wide limit of 64 concurrent inbound TLS
handshakes prevents excess handshakes from competing with established streams.

## 11T — bounded source and attempt budgets

The guard shares budgets across all network listeners in the Core process,
before expensive work. IPv4-mapped addresses share their IPv4 bucket; IPv6
sources are grouped by /64. No source ports form part of the guard identity
(UDP relay sessions themselves still use the address/port tuple).

| Control | Core aggregate | Per IPv4 address or IPv6 /64 |
| --- | ---: | ---: |
| TCP-family connection attempts per one-second window | 512 | 64 |
| Active TCP-family sessions | Stage 11R budget | 32 |
| Accepted UDP packet attempts per one-second window | 20,000 | 2,000 |
| New UDP session attempts per one-second window | 128 | 32 |
| Active UDP sessions | Stage 11R budget | 32 |
| Concurrent inbound TLS handshakes | 64 | stream session cap |
| Source entries | 4,096 | one |

Existing lower per-Flux, listener and session limits still apply; the earliest
limit wins. A fixed one-second window allows a burst across a window boundary.
The source table is capped; idle entries expire after one minute and are swept
at most once per second during use or inspection. Active entries are never
evicted. Exhaustion fails closed rather than allocating or queuing unbounded
work. Failed admissions still consume attempt capacity. Reservations are
released on error, cancellation, owner death and normal retirement. No
persistent blacklist, source-level logs, distributed quotas or automatic
unblocking API is introduced. Shared NAT and IPv6 /64 clients share capacity,
so high-density deployments should take these initial trusted defaults into
account. These controls do not replace upstream network filtering or DDoS
mitigation.

UDP continues to limit response credit to one packet per forwarded request
and at most four times cumulative forwarded request bytes, with explicit
amplification rejection reporting. This is not proof of UDP sender identity;
deployment-approved source CIDRs and upstream anti-spoofing remain essential.

## 11U — redacted diagnostic counters

Existing authorized dataplane diagnostics add `network_security`: configured
limits, current tracked source count, active stream/datagram/handshake counts,
invalid-source, table-pressure, aggregate-rate, source-rate, source-session
and handshake rejection totals. Per-listener counters add `abuse_rejected`,
`policy_recheck_denied`, `destination_dial_failed` and
`udp_amplification_rejected`. A recheck failure includes inability to verify
policy (fail closed); it is not necessarily an explicit administrative deny.
A dial failure can include a DNS/peer policy failure after initial admission.
No source identifiers, destinations, credentials, request bodies, raw errors,
or per-attempt event records are exported. Counters are sampled, not an
atomic snapshot across components, and reset on Core restart.

Tests cover rate and source caps, mapped and IPv6 addresses, bounded table
reclamation, concurrent/idempotent releases, shared capacity across real
TCP-family sockets, and classified amplification rejection. The final typed
management and deployment acceptance checkpoints follow in 11V–11X.
