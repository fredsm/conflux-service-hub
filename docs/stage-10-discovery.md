# Stage 10D–10F — Release providers and discovery

Schema 17 is unchanged. Software Management now supports explicitly requested
release discovery and manual metadata registration. It does not download
artifact bytes, verify publisher signatures, publish artifacts, install software,
or start processes. No schedules or automatic updates are enabled.

## 10D — provider and observation contracts

A definition pins the current enabled registry revision. Discovery returns
normalized release candidates with source identity, version, publication time,
prerelease flag, and asset descriptors (identity, name, optional platform,
declared size, optional upstream digest claim and source URL). An unknown
platform is not a compatible Linux platform; GitHub and explicit HTTPS infer
only unambiguous Linux amd64/arm64 names. A digest claim is never verification
evidence or a local artifact digest.

Stable excludes prereleases; prerelease selects prereleases; exact compares
literal version/tag. Candidate ordering is newest publication time first with
a deterministic source-ID tie break, not lexical or assumed SemVer ordering.
An exact query with ambiguous matching observations fails closed. The result
identifies its selected observation; it is not a deployment recommendation.

Hashes of software ID, revision and canonical candidate metadata identify
immutable observations. Repeated identical results are idempotent; changed
upstream metadata creates another observation (no silent replacement).
Release and asset rows are inserted atomically. The local artifact digest
association remains NULL; the artifact store remains empty. History is
readable for pinned revisions even after edits. No automatic deletion is
introduced; quotas fail closed until the later retention checkpoint.

All provider calls are bounded: 2 MiB metadata per response, 90 candidates,
64 assets per candidate and 512 matching assets per discovery; 4 concurrent
discoveries, one per software ID, 30-second persisted refresh cooldown and a
10-second total discovery deadline. History is capped at 256 observations per
software, 4096 observations globally and 128 MiB of canonical release metadata
(asset rows duplicate descriptor metadata). No database transaction spans
remote network I/O.

## 10E — GitHub

Use the approved repository's Releases API, not browser-download URLs or
arbitrary user paths. Stable/prerelease lists are bounded to three pages of
30; a full final page is marked truncated, and selection is within that
window. Exact uses the tag endpoint. Drafts and releases without uploaded
assets are omitted. Asset IDs and optional SHA-256 claims are metadata only.
Public sources need no token. Private repositories use the pinned api-token
and existing exact revision acquire grant; this phase uses it only for
metadata reads. The current human permission/recent authentication, software/
registry revisions, enabled state, credential version/expiry, and grant are
rechecked before each request and before persistence. Credentials are resolved
internally per request, scoped to the exact API origin, not returned or stored
in observation metadata. Revocation cannot recall a request already sent but
prevents further requests and persistence. Response errors are redacted.

## 10F — generic manifests, HTTPS and manual registration

The HTTPS manifest endpoint is a single JSON document with strict format 1:

```json
{
  "format": 1,
  "releases": [{
    "source_id": "release-1",
    "version": "2026.1",
    "published_at": 1767225600,
    "prerelease": false,
    "assets": [{
      "id": "server-amd64",
      "name": "server-linux-amd64.tar.gz",
      "platform": {"os": "linux", "arch": "amd64"},
      "size": 123456,
      "url": "https://releases.example.net/server-linux-amd64.tar.gz"
    }]
  }]
}
```

Asset URLs are HTTPS and same-origin as the manifest; no embedded credentials,
query strings or fragments. Optional claimed_sha256 is lowercase hex. Size
zero denotes unknown. Explicit HTTPS registry definitions require exact
version selection and create a single asset descriptor from the configured
URL without contacting it or obtaining binary bytes. Manual registries accept
user-supplied metadata with no asset URLs or credentials (actual file import
is a later acquisition feature).

Network metadata requests are limited to public HTTPS port 443, system TLS
trust, no environment proxy, no redirects, no compression, bounded headers,
all DNS answers validated, numeric-IP dialing, no private/link-local/
reserved/local-interface destinations. Private GitHub means authenticated
repositories on the public GitHub API, not arbitrary private network hosts.
Host-approved private network egress and custom trust configuration remain
future explicit capabilities; no implicit access to local management or
metadata services. This policy does not grant artifact-download egress.

### Management API

Under /management/v1/software/definitions/{id}:

- POST /discover: {"expected_revision":1} (GitHub, manifest, explicit HTTPS).
- POST /releases: {"expected_revision":1,"release":{...candidate...}}
  (manual registry only).
- GET /releases?revision=1&limit=20&after=...: paginated observations;
  defaults to current revision, ordered by immutable ID, not version.

Mutation requests require the existing administrator registry-write
permission, CSRF and recent authentication; reads use software.read.
Responses contain metadata, selected_release_id, truncated status or
pagination; no tokens, raw HTTP payloads or artifact data.
Acquisition/installation permissions remain reserved and unassigned.

Both CI workflows remain required. 10G–10I introduces secure acquisition,
artifact storage and verification. The independent CONFLUX updater and
native deployment remain unchanged.
