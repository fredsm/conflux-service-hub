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
