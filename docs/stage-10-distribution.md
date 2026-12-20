# Stage 10J–10L — Private artifact repository and distribution

Schema 17 remains unchanged. The existing Linux repository owner and acquisition opt-in also gate publication and delivery; no new listener, privilege, worker, general storage root, or updater integration is introduced. Publication is explicit, never automatic.

## 10J — Publication and inventory

- GET /management/v1/software/artifacts: paged digest, size, state and creation time.
- GET /management/v1/software/publications and /publications/{id}: metadata only.
- PUT /management/v1/software/publications/{id}: administrator, CSRF, body containing publication and expected_revision. Publication revision starts at 1, expected_revision starts at 0. Fields: id, revision, software_id, software_revision, release_id, asset_id, verification_id (acquisition job ID), digest, enabled.
- The exact asset association and verification evidence must match the currently enabled software and registry revisions, trust policy, active verification key pin and verified digest. Retain-only and quarantined objects cannot be published. The object is rehashed before publication.
- Only enabled and revision may change. Disable even if current trust is invalid. DELETE a disabled publication with expected_revision to retire the ID permanently (tombstone in platform_settings), preventing old machine scopes from authorizing new content.

## 10K — Private HTTPS delivery

GET or HEAD /management/v1/software/distribution/{id} uses the existing HTTPS management ingress and machine bearer credentials, not human sessions. Issue an exact read scope software-publication:<id> and an explicit client policy allowing GET and/or HEAD. Other scopes do not authorize downloads. No additional service port or OS rights. The application serves bytes from the protected descriptor with SHA-256 ETag, single-range/If-Range and HEAD support using Go HTTP streaming; private no-store, attachment, no arbitrary path. Four simultaneous readers and a four-minute request deadline; clients can resume by range. Each admission hashes the whole object and checks trust and policy before serving. Rechecks take place on the first read and at least every MiB or second of active reading. A revoked stream truncates rather than serving further bytes at the next check. Bytes already delivered cannot be recalled.

The CDN/general storage and cache engines must not mount the private root. The initial distributor is a dedicated management HTTPS route, not a configurable CDN Flux or cache origin. Configure the reverse proxy not to cache or buffer this route; use HTTPS and suitable upstream timeouts. A future dedicated data-plane adapter can reuse the same publication admission without exposing raw paths.

## 10L — Retention

GET /management/v1/software/retention previews up to 32 age-eligible unreferenced artifacts; default seven days, policy revision 0 until explicitly set. PUT accepts policy (revision, minimum_age_seconds) and expected_revision; one hour to one year, no automatic deletion. POST /retention/detach accepts release_id, asset_id, digest; explicit unlink only if no publication, deployment revision, observation or operation pins the digest. POST /retention/prune accepts expected_revision and digests (1–32 exact validated digests). It rechecks policy, age, all references and active operations transactionally. No pruning with open readers or pending acquisition. Verification rows for removed objects are deleted transactionally; acquisition job outcomes and audit records retain historical digest information. Database commit precedes descriptor-relative unlink; startup recovery removes orphan files. Commit or cleanup uncertainty blocks repository mutations until restart/recovery. No automatic retention scheduler, deployment/rollback engine or typed console in this checkpoint.

## Verification gates

Run both existing CI workflows. Native Debian LXC acceptance should exercise two clients with different scopes, GET/HEAD/range, revocation, resume, restart, stale trust and retention previews; confirm the updater and ordinary CDN/file services remain unchanged.
