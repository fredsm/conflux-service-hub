# Stage 7J-7L - whole-object caching

Schema remains **14**. Reuse the typed cache-policy resource registered in Stage 7A-7C. No configuration migration, additional database or deployment service is needed.

## Execution and budgets

Register a cache policy and add its ID to both the CDN's exact resource references and settings:

    {"definition":{"id":"map-cache","name":"Map cache","kind":"cache-policy","cache_policy":{"mode":"disk","max_bytes":1073741824,"max_object_bytes":67108864,"default_ttl_seconds":300,"max_ttl_seconds":3600}},"expected_revision":0}

    {"sources":[{"kind":"remote","resource_id":"map-origin"}],"cache_policy_id":"map-cache","max_response_bytes":1099511627776}

The policy may use memory or disk. Each running Flux has its own isolated cache; reusing a policy does not share cached objects. Memory and disk reservations include pending fills and pinned readers. Per-policy byte/object caps, 256 entries per Flux, and process-wide caps (256 MiB memory, 1 TiB disk, 1024 combined entries) bound resource use. Opportunistic expiration and least-recently-used eviction release unpinned objects. Concurrent requests can bypass a duplicate fill; no unbounded wait queue is created. Full/failed cache allocation does not prevent ordinary streaming.

Disk objects use Linux anonymous temporary inodes (O_TMPFILE) in the private SQLite state directory. No cache pathname is user-configurable and no cache object enters SQLite, its backups or the registered storage hierarchy. A conservative free-space guard retains at least 128 MiB or five percent of the filesystem and accounts for concurrent reservations; other processes can still consume disk space. The directory must support anonymous temporary files; disk-cache activation fails closed otherwise. Memory and disk entries are disposable: stopping/replacing a Flux or restarting CONFLUX discards them. Persistent disk indexes, admin purge, advanced lifecycle/revalidation and segment storage are later work.

## Keys and freshness

A key hashes the actual Flux ID/revision, selected source ID/revision, cache policy revision, canonical mapped object path and (for filesystem sources) the live filesystem object version. The cache does not use arbitrary URLs, forwarded caller headers or query parameters. Every request still passes service admission and live desired revision/resource/grant checks. Cache policies are pinned; editing one fences the old runtime until reapplied.

Local and mounted objects are opened securely on **every** lookup, including hits. Their metadata/version must match; a missing mount, denied object or changed file never reveals a cached copy. Successful complete fills are rechecked against a fresh open before publication. Hybrid delivery always evaluates prior ordered sources before considering a later source's cache.

Remote whole-object responses must be successful 200 responses with known bounded content length, identity encoding and clean framing. Only complete unconditional GETs populate or hit the cache. HEAD, ranges, preconditions, caller cache directives, unknown-length objects and origin Vary/cookies/private/no-store/no-cache/ambiguous directives bypass. Authenticated origins (Vault credentials, client certificates or custom trust profiles) always use live transport in this checkpoint. The shared content is scoped to the admitted Flux, not shared across Fluxes or keyed by a caller credential.

The origin's s-maxage/max-age or valid Expires controls freshness when present; otherwise use default TTL. Cap by max TTL and account conservatively for Date, Age and request delay. Never serve stale; expiry causes ordinary source retrieval. A caller bypass does not invalidate an otherwise fresh entry. All downstream responses retain no-store and the established safe content headers. No partial, error, rejected, canceled, oversized or incomplete response is published.

Range/conditional delivery remains fully operational through existing live sources; policies explicitly requesting range segments are not activatable until that implementation lands. No segment caching or range coalescing is silently enabled.

## Verification and diagnostics

HTTP metrics add aggregate cache hits, misses, stores and bypasses for the observed instance. Draft validation exposes the pinned cache revision without performing file/network I/O. Tests cover memory/disk reservation, anonymous disk objects, eviction with pinned readers, expiration, abort/duplicate fill, origin cache directives, local file changes, hybrid source priority, policy revision fencing and real systemd disk-cache delivery through authenticated service admission.
