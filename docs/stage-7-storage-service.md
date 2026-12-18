# Stage 7P–7R: storage foundations and diagnostics

## 7P — Shared storage service

The core owns one read-only storage service. A resource scope pins the resource
ID, revision, approved physical root, canonical object prefix and a required
live operation authorization callback. Open and metadata-only Stat use the
same descriptor-based secure filesystem access; neither an API nor a client
can select a root dynamically. Preparing a scope performs no filesystem IO.
No listing, create, upload, rename, removal or write interface is implemented.

The process admits at most 256 outstanding reader acquisitions, with at most
64 for a resource ID across Fluxes and revisions. Slots include pending opens,
are released on error or descriptor Close, and never queue. A saturated source
returns 429 without trying a different source. Management availability probes
have four independent slots. Kernel-blocked mounted filesystem calls still
cannot be forcibly interrupted; these budgets bound outstanding acquisitions.

## 7Q — Request security

The embedded executor binds the canonical original admitted request path to
the running revision lease. Both local and remote adapters independently
derive the exact mapped name from that path, the admitted route prefix and
the pinned source prefix. Registry snapshot validation includes the prefix.
A mismatched object cannot be opened or fetched; denied/invalid paths and
busy storage never trigger hybrid fallback. Live desired revision, source
dependencies, origin TLS, egress and Vault grants remain checked. The default
protected roots additionally exclude updater state, private service state and
the CONFLUX cache location.

## 7R — Diagnostics

The existing authorized storage-status response reports read/seek/write
capabilities (write is false), resource and process reader limits, and a
point-in-time active acquisition count. A denied root reports no capability.
Probes do not list files. CDN HTTP activity now includes ordered per-source
resource ID, kind, revision, attempts, genuine not-found misses, completed
2xx/3xx responses, and failures (including client rejection and abortion).
These are bounded process-local counters, reset with runtime replacement.
A request falling through multiple sources counts one attempt for each source;
cache hits count as successful delivery through their source. In-flight
counters are sampled independently and need not balance until requests end.
The management activity panel shows the same counters. No paths, headers,
credentials, raw filesystem errors or request identifiers are included.

## Compatibility and verification

Schema 14 is unchanged. The migration, updater, deployment topology and all
existing pipeline, proxy, CDN and cache interfaces remain intact. Tests cover
scope isolation, authorization, shared budgets across revisions, idempotent
Close, metadata, exact mapped-path binding and management/native diagnostics.
Run both Foundation and Native CI workflows before Stage 7S–7U.

Stage 8 can reuse the scoped service, but protocol-specific admission,
directory listing, write permissions, quotas, atomic uploads and mutation
semantics must be designed and verified before enabling file-service writes.
