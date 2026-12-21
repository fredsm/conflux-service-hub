# Stage 11P–11R: network execution placement and resource supervision

Schema 19 is unchanged. No additional native companion or privileges are required.

## 11P — ingress placement

Embedded execution continues to be the default. The trusted deployment setting
`CONFLUX_ENABLE_INDEPENDENT_INGRESS` also applies to deployment-approved TCP
Proxy and Forward Proxy listener addresses (including optional SOCKS5 ALPN).
On supported unprivileged Linux the existing authenticated, same-binary
descriptor-transfer ingress process owns the listening socket; Core receives
accepted descriptors and performs TLS/mTLS, client admission, route correlation,
destination resolution, policy checks and forwarding. The ingress child has
no Vault access or authority to dial destinations. An independent owner failure
does not fall back to embedded ownership. UDP remains embedded because its
per-source datagram sessions do not use accepted TCP descriptors. This does
not expand independent Flux worker execution capabilities.

## 11Q — connection lifecycle

TCP-family listeners share an accept/session supervisor. Listener retirement,
policy/generation changes and unexpected owner exit cancel old sessions
immediately. Failed network listener bindings and unexpected listener exits
are retried with bounded exponential backoff (2–30 seconds) as long as the
same generation and ownership remain desired. Orderly Core shutdown stops
acceptance and gives existing network streams up to three seconds (or half
the remaining shutdown deadline, whichever is shorter) to finish naturally;
then cancels and closes remaining sockets. UDP stops immediately. The
existing stream idle, lifetime and byte limits remain enforced.

## 11R — shared resource accounting

Per-listener and per-Flux limits continue to apply. Additional process-local
Core-owned reservations span TCP Proxy, Forward Proxy, SOCKS5 and UDP Relay:

| Resource | Limit |
| --- | ---: |
| Total network sessions | 512 |
| TCP-family sessions | 256 |
| UDP sessions | 256 |
| Estimated application buffer reservation | 128 MiB |
| Concurrent destination setup operations | 32 |

A TCP-family session reserves 256 KiB before TLS or upstream work. A UDP
session reserves 80 KiB plus seven times its configured maximum datagram size
before destination setup. These are conservative accounting weights, not
actual measured heap usage or OS socket-memory guarantees; large datagrams
or mixed workloads may reach the byte budget before the session ceiling.
A session or setup that cannot reserve capacity fails closed without waiting
in an unbounded queue. All exits release capacity idempotently. Ordinary HTTP
gateway and file services keep their existing independent limits.

The diagnostics endpoint adds `network_resources` with limits, active and
peak reservations and categorized rejection counters, without destination,
client or payload labels. Counters are process-local, not durable quotas.
The management console and further network security/abuse diagnostics are
planned for the remaining Stage 11 checkpoints.

## Acceptance

Unit coverage exercises shared reservations, concurrent release and rejection.
Socket-level tests cover graceful drain, forced cancellation, rejection before
dispatch, and Linux owner death with a full listener. Core integration tests
run TCP (plain and mTLS), Forward Proxy (HTTP, CONNECT, SOCKS5) with independent
ingress on Linux, and confirm UDP remains embedded. Verify both Go Foundation
and Native Deployment CI workflows before 11S–11U; actual LXC acceptance
remains part of the final stage group.
