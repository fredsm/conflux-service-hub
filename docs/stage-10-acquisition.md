# Stage 10G–10I — Secure acquisition and verification

Schema 17 is unchanged. The independent CONFLUX updater, runtime workers,
CDN, file services and existing listener behavior are unchanged. Software
acquisition is a separate, non-root, Linux-only control-plane capability,
disabled by default. Enable it with the root-controlled Core environment
CONFLUX_ENABLE_SOFTWARE_ACQUISITION=true (or -enable-software-acquisition).
Restart Core; no new network listener or privileged agent is introduced.

## 10G — protected acquisition

The artifact repository is software-artifacts beside the local SQLite database
(default /var/lib/conflux/software-artifacts). It is excluded from all generic
storage roots by the existing protected database parent. The directory is
private 0700, owned by Core, descriptor-relative, no symlink/magic-link/mount
traversal, exclusively locked. Only private 0600 single-link regular files with
internal job/digest names are used. Files are staged, synced, hashed, and
atomically promoted without replacing an existing object. An existing digest
object is independently rehashed before deduplication. Database links are
committed only after filesystem publication. Unknown outcomes block further
acquisitions until startup recovery. Neither staging nor retained objects
are exposed to clients or executable.

One acquisition (including a pending manual upload) at a time, 1 GiB maximum
per artifact, 8 GiB total retained artifact bytes, up to 4096 job records,
with free-space reserve max(128 MiB, 5% of volume). Capacity is conservative;
deduplication does not bypass reservation. Remote streaming is bounded and
cancellable; no whole-artifact memory buffering. HTTP destinations are public
HTTPS port 443, system trust, DNS-validated numeric dialing, no proxy or
compression. Generic/explicit HTTPS requires exact source URL, no redirect.
GitHub uses the pinned repository's asset API; one HTTPS redirect to a known
GitHub release asset host is allowed with credentials and referer omitted.
Redirect URLs are never persisted or logged. No arbitrary private-network
origin or custom trust is enabled. No archive extraction occurs.

## 10H — jobs and manual import

An administrator with software acquisition and registry-write permissions,
CSRF and recent authentication starts a job bound to the exact current enabled
software/registry revisions and immutable release asset. Existing schema-17
deployments gain the reserved acquisition permission for the explicit
administrator role when the runtime is enabled. No operator or viewer acquires
artifacts. Registry grants remain scoped and revision-pinned. Remote download
jobs run asynchronously, with a four-minute overall bound, progress checks at
1 MiB or one-second read boundaries and a final authorization recheck. In-flight
network reads cannot be recalled when a grant is revoked, but further work and
final linking fail closed when authorization is rechecked. Jobs retain progress
and outcomes but never store session token hashes or source credentials.

Manual assets must have a positive declared size. Upload sequential raw chunks
of at most 1 MiB, with Content-Length and exact acknowledged offset. A chunk
is acknowledged only after fsync and durable progress update; the final chunk
triggers verification. No arbitrary local path, filename or upload destination
is accepted. Cancel explicitly to release an incomplete job. Restart cancels
rather than resumes interrupted work, removes private stages and orphaned
digest objects, and marks interrupted jobs failed. Retained DB objects must
exist with exact sizes; unsafe entries, missing files and unresolved recovery
fail activation closed. No automatic cleanup of retained artifacts/history yet.

### API

Under /management/v1/software/acquisitions:

- POST with software_id, revision, release_id, asset_id (and optional proof)
  starts a job, returns 202 and job ID.
- GET /{id} reads state, received, expected_size, outcome and digest.
- GET lists bounded job metadata.
- PUT /{id}/chunk?offset=0 with application/octet-stream and Content-Length
  sends a manual chunk. Read the acknowledged received count before proceeding.
- POST /{id}/cancel requests cancellation (remote status can remain running
  until the job stops). Only the initiating administrator controls a job.
- List exposes acquisition_available; all mutating routes fail closed if disabled.

## 10I — verification

All complete bytes are SHA-256 hashed and checked against declared size and
upstream digest claims. An upstream claim alone is not authenticated publisher
evidence. retain-only yields retained-unverified and does not endorse
publication. pinned-digest compares the independently configured digest and
yields integrity-verified. signed-manifest verifies Ed25519 with the exact
current Vault verification-key pin, not a key provided by the artifact.

The optional proof has manifest and signature fields, both base64-encoded
standard JSON byte strings. Sign the exact canonical compact UTF-8 JSON (Go
encoding/json field order below, no whitespace or trailing newline):

```json
{"format":1,"software_id":"app","version":"v1","asset_id":"linux","platform":{"os":"linux","arch":"amd64"},"size":123,"sha256":"<64 lowercase hex characters>"}
```

The manifest is strictly bound to the software identity, version, asset,
platform, size and SHA-256. Malformed proofs, mismatched digests/sizes and
incorrect signatures quarantine completed bytes without linking them to the
release. Transport limit failures discard incomplete bytes. Verification
evidence is recorded transactionally with the job and exact software revision;
a different policy or release cannot inherit that evidence from deduplication.
Previously quarantined/revoked objects cannot be silently promoted. A global
artifact state is not a publication or deployment authorization. Signature
proofs are supplied explicitly at acquisition; automatic discovery of publisher
signature sidecars and additional signing formats remain future integrations.

Both CI workflows must pass, followed by target Linux/LXC acceptance before
using acquisition on production systems. 10J–10L introduces the private
artifact repository distribution and retention interfaces; installation
remains disabled.
