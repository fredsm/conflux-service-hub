# Stage 7M-7O - segment caching, freshness and lifecycle

Schema **14** remains unchanged. A disk cache policy may now enable
`cache_ranges` and select a power-of-two `segment_bytes` from 64 KiB
through 8 MiB, subject to the existing object and total budgets. Example:

    {"mode":"disk","max_bytes":1073741824,"max_object_bytes":67108864,"default_ttl_seconds":300,"max_ttl_seconds":3600,"cache_ranges":true,"segment_bytes":1048576}

## Range segments

Single unconditional GET ranges are aligned to fixed segments. An operation
may prefetch at most eight segments and 16 MiB total; larger or multipart
ranges, HEAD, preconditions and caller cache directives retain the live
delivery path. The downstream response is still exactly the requested byte
range with its actual length and Content-Range, subject to the Flux limit.
Large files need not fit the whole-object cache.

Local/mounted files are securely opened for every request. Segment keys
include the opaque file version; a fill is checked against a fresh secure
open before publication. Remote segments require a permitted HEAD request,
known total length, a strong ETag, bytes support and cacheable freshness.
An origin that does not meet these prerequisites is served live. Fetch each
aligned range using If-Match, validate its exact 206 Content-Range, length,
ETag and encoding, and publish only complete segments. A generation change
or unsupported range retries the original live request to that same source;
origin denial, invalid partial response or transport failure is terminal.
The metadata index expires, and each segment has its own bounded freshness.
No segments from different strong validators are combined.

Hybrid priority, source and policy revision checks, credential/custom TLS
bypass, per-client admission, no-store downstream, and the existing limits
remain in force. A range fill is a complete bounded origin segment, not a
partial downstream object. Whole objects and segments share the same budget
and are independently evictable.

## Freshness and revalidation

Complete remote objects with strong ETags may remain privately retained
for at most 60 seconds beyond freshness expiry, only as candidates for
conditional HEAD revalidation. They cannot be delivered stale. An exact
strong-tag 304 with explicit valid freshness and no incompatible metadata
refreshes the entry without downloading its body. Other responses discard
the expired candidate and use normal live delivery, or fail closed on
transport/authorization failure. Segment indexes are rediscovered via HEAD
after expiry; expired segments are fetched again rather than extended based
only on a HEAD response. Weak/no validators, incompatible origins and caller
cache directives continue to bypass revalidation.

## Lifecycle

Every running cached Flux sweeps expired entries every 15 seconds, in
addition to lookup-time expiration and bounded least-recently-used eviction.
Stop/replacement/restart releases cache objects; active pinned readers can
finish before their reservation is released. No persistent disk index or
background origin fetch is introduced.

Protected management endpoint:

    POST /management/v1/fluxes/{id}/cache/purge
    {"expected_revision":1}

Requires Flux write permission, a recent authenticated session, CSRF and the
exact desired and observed running cached revision. The authorized request
is recorded in the durable audit trail and the actual runtime outcome in the
orchestrator journal. Purge retires all entries in that Flux, increments the
cache epoch, and prevents fills started before purge from publishing.
Admitted pinned readers may finish. No other Flux sharing the policy is
purged. The management HTTP activity dialog exposes purge and cache counts
(including entries retained for revalidation, pending and pinned reserved
bytes), range hits/fills, revalidations, expiry, eviction and purge counters.
Path-specific purge and persistent cache indexes are not implemented.
