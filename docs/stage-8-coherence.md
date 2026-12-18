# Stage 8S–8U — publication coherence, security and diagnostics

Schema remains **15**. Deployment settings, service listeners, SSH host keys,
TLS/mTLS and the independent updater are unchanged. File services remain
operator opt-in.

## 8S: CDN coherence

The Stage 7 local CDN already opens the admitted file for every request, and
keys whole-object and segment cache entries by its observed version. A missing,
replaced or denied object cannot use an earlier cache key. This remains the
primary correctness boundary, including changes by an external storage owner.

Every managed atomic publication or metadata mutation (HTTPS, SFTP, WebDAV)
now notifies the process-local cache budget at the shared storage outcome
callback, before finalizing the mutation journal. A published or uncertain
outcome issues the fence even when SQLite finalization later fails. Merely
starting an upload, checkpointing bytes, canceling or failing before
publication does not invalidate the cache.

All local whole-object and range-segment entries are retired across the
running CDN Fluxes. This is deliberately conservative because separate
approved roots and mounted aliases may refer to the same content. It avoids
requiring an unreliable lexical reverse mapping of files to services.
In-flight local fills capture an independent epoch before opening the source;
they cannot repopulate a retired generation. Existing immutable pinned
readers can finish; the budget retains their bytes until close. New requests
still perform a current secure open. The global manual purge fences both
local and remote epochs as before.

Remote-origin entries, freshness and in-flight remote fills are unaffected.
A remote CDN source that proxies the same underlying filesystem is opaque to
CONFLUX; its independent origin TTL/revalidation/purge rules still apply.
Hybrid sources continue to check local presence before remote fallback.
A restart begins with empty caches and recovers publication uncertainty from
the durable journal.

The CDN metrics add `cache_local_invalidations` (publication notifications
received by the instance, not number of removed objects). Existing cache hit,
range, eviction and manual-purge counters retain their meanings.

## 8T: security and lifecycle

- The shared transactional file-admission check independently validates
  persisted bearer or mTLS credential scopes, creation/expiry, revocation,
  client status, resource and live share/Flux revision. The protocol adapter
  still independently enforces actual method policy and live transport.
  WebDAV's stat used internally for an authorized write can use the write
  scope; no write-only stat is returned as a read response.
- SFTP must start at zero expected size and reserve each sequential write;
  the fixed-size append API cannot bypass the SFTP path. A durable SFTP
  checkpoint must match the expanded reservation.
- The periodic cleanup excludes active operations and uncertain committing
  sessions, but promptly fails retained inactive sessions whose client,
  credential or desired configuration no longer authorizes the operation,
  rather than waiting for their full retention period. A failed database
  check that is not a definite denial retains the data for retry.
- Read-only inventory diagnostics cannot clear a dirty quota, modify a
  reservation, authorize a file access, or resolve an uncertain journal.

A managed writable share must have exclusive managed writers (or be backed
by independently enforced OS/filesystem quotas). CONFLUX's logical ledger
does not automatically track arbitrary external writes. Inventory checks can
identify count/size or physical identity drift; they cannot prove the absence
of same-size external changes or prevent a concurrent external writer.
Stop external writers before checking. No automatic force-reset of a dirty
ledger or client charge is provided: unresolved publication requires
offline, operator-controlled reconciliation/backup review. Do not manually
remove journal or reservation rows to unblock transfers.

## 8U: operational diagnostics

The human-session management API requires ConnectivityRead; service tokens
cannot use these endpoints. Diagnostics never return physical mount/inode
identity, file paths, transfer IDs, credential material, journal payloads or
raw errors.

| Endpoint | Output |
|---|---|
| GET /management/v1/file-services/status | Process-local protocol counters and aggregate persisted pending/dirty/uncertain state; runtime.enabled false when opted out |
| GET /management/v1/connectivity/{share}/file-status | Current configured limits, share/storage revisions, quota state, committed/pending bytes/files and unresolved counts |
| POST /management/v1/connectivity/{share}/file-inventory | Explicit CSRF-protected bounded read-only inventory of an approved writable share; aggregate size/count/free-space comparison |

The inventory API grants no new storage access, runs one check at a time,
uses the existing bounded secure inventory, and refuses measurement if pending
uploads or unresolved publication exist. A changed ledger/configuration
during measurement returns a non-authoritative status instead of silently
reconciling. A stalled kernel filesystem operation is not forcibly killed.
No inventory scans run on routine diagnostic polling.

Per-protocol counters are process-local: started/committed/canceled uploads,
durable checkpoints and bytes, successful read calls and bytes delivered
(including progress on failed reads), completed mutations, failures and
bounded denial/limit/conflict/timeout categories. SFTP read calls are packet
level rather than whole file counts. Publication/uncertain/finalization and
sweep failure counters are independent of request success: an uncertain or
failed finalization can still have changed disk state. Ledger diagnostics are
durable; counters reset on restart. The typed editor and visualization
remain 8V–8X.

## Acceptance

Unit tests cover separate local/remote generations, pinned snapshots and
pending fills; live Linux protocol tests warm both a whole-object memory
cache and a disk range cache, then replace/delete through HTTPS and SFTP and
replace/move/delete through WebDAV. Manager tests cover publication-only
notifications, independent credential scope enforcement, revocation cleanup,
inventory drift and metrics. Management tests cover protected diagnostics and
CSRF. No new schema migration or build dependencies.
