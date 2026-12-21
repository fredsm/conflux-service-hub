# Stage 12G–12I — Read-only Git configuration sources

Schema 22 adds separate Git repositories, immutable revisions, credential
grants, snapshots, refresh status and Blueprint import provenance. Local
Blueprints and deployments work without enabling any Git repository.

## 12G — registry and security

The first provider is GitHub (owner/repository, no arbitrary URL).
Register a repository with id, name, provider "github", repository, ref_kind
(branch, tag or commit), ref (exact name or 40-digit lowercase commit SHA),
path (directory of Blueprint JSON files, "." for root), enabled and optional
credential (record_id, version). Public repositories omit credentials.
Private repositories use a read-only Contents bearer token stored as an
api-token in Vault. Credential authority is explicit: the grant is tied to
the exact repository revision and token version, separate from Flux and
Software grants. Edit/rotation requires a new grant. Vault deletion is
blocked while historical repository references exist. Core cannot verify a
token's external permissions; provision a least-privilege read-only token.

Protected Git read metadata/content is limited to administrators and
security administrators. Registry changes, refresh and imports are
administrator operations; credential grants require GitTrustWrite and
VaultWrite. Writes require CSRF and recent authentication. Existing user
and role boundaries stay intact.

## 12H — immutable fetch

Only GitHub Git data HTTPS GETs are permitted. Reuse the existing public
egress transport with DNS pinning, numeric IP dialing, verified TLS, no
proxies, redirects, compression or arbitrary URLs. Branches and tags resolve
to an exact commit; annotated tags are followed at most four times. The
commit pins its root tree, and each nonrecursive tree and blob response must
match the expected object ID. Each JSON blob's Git SHA-1 object ID is
verified against its exact bytes and SHA-256 is retained. GitHub is the
trusted source of commit/tree metadata; this is not commit-signature
verification. No checkout, clone, hooks, submodules, scripts, binaries or
working tree. Config directory traversal is bounded and does not follow
symlinks. Every JSON file under the configured directory must be a valid
typed Blueprint; executable JSON, malformed files, duplicate Blueprint IDs,
truncated trees and oversized input invalidate the whole refresh.

Limits: 64 repositories, 128 revisions each, 64 snapshots per repository,
128 MiB global snapshot inventory, 32 JSON files, 1 MiB total source bytes,
128 KiB/file, 32 trees, 4096 entries, 72 requests, 45 seconds per refresh,
30-second per-repository cooldown (durable), shared provider concurrency
budget (4). Retention is bounded by rejection, not silent eviction.
No automatic polling or Git writes. Other Git providers, private-network
Git servers, SSH and signed commit trust are later extensions.

## 12I — discovery and import

Snapshots retain exact source bytes, path, blob and SHA-256 digests,
repository revision, resolved commit and root tree. Their identity is a
SHA-256 digest of the canonical snapshot; repeated same revision/commit
refresh is idempotent. Failed refresh preserves the last good snapshot
and exposes only categorical status, not raw provider errors. The requested
state marks a durable attempt, not proof a refresh is still running after
restart. Each provider request and final publish rechecks the live human
session, repository revision, credential version and grant.

An administrator may explicitly import an individual validated file into
the local Blueprint registry using expected_revision. The local Blueprint
revision and source provenance are saved in one transaction; import never
assigns deployment or Git ownership, activates services or auto-applies drift.
Historical retained snapshots may be manually imported without network access.

Endpoints under /management/v1/git-repositories:
- GET /, GET /{id}, GET /{id}/revisions/{revision}, PUT /{id}
- GET/PUT /{id}/revisions/{revision}/credential-grant (PUT {allow})
- GET /{id}/status, POST /{id}/refresh ({expected_revision})
- GET /{id}/snapshots, GET /{id}/snapshots/{snapshot}
- GET /{id}/snapshots/{snapshot}/file?path=...
- POST /{id}/snapshots/{snapshot}/import ({path,expected_revision})

GET /management/v1/blueprints/{id}/revisions/{revision}/git-source returns
provenance. Git source snapshots are metadata and configuration only;
reconciliation and automatic changes follow in 12J–12L.

Tests exercise bounded discovery, object integrity, tag resolution, invalid
source rejection, scoped grant/revocation, idempotent snapshots, import
provenance, migrations and rollback. Both CI workflows are required.
