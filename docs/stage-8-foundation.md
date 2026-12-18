# Stage 8A–8C — File service contracts and schema 15

This checkpoint establishes configuration and durable metadata. HTTPS File
Service (`file-service`), SFTP (`sftp`) and WebDAV (`webdav`) are catalog
entries only. No file-service runtime, SSH listener, WebDAV methods, directory
listing, write access, transfer or quota enforcement is enabled. CDN remains
read-only and retains its established authorized reads and independent cache.

## 8A — Shared model and security boundaries

One storage service will supply descriptor-relative operations to all three
adapters. A typed file share refers to a registered storage resource and a
canonical relative prefix. It never contains a physical absolute path.
A share is reusable across protocols, while grants restrict the client, path
and operation. The existing deployment-approved roots, protected roots,
mount identity, non-root OS permissions, live client authentication, scoped
Flux authorization and revision checks remain mandatory. An explicit deny
wins; no matching allow denies. Both paths of move/copy must be authorized
independently and directory traversal must check each disclosed object.
A grant decision is metadata only, never actual admission. The virtual root
can only be listed or inspected; it cannot be transferred or mutated.

Initially paths use the existing canonical relative ASCII grammar; empty
prefix denotes the share root. The reserved `.conflux-staging` path segment is
not allowed in file-share configuration. Stage 8D–8F will design the
descriptor-based extended filename codec, directory operations, write
capability and staging exclusion in **all** readers (including CDN).
Do not create staging content until that exclusion exists.

Writable shares require writable storage metadata and explicit positive
share, pending-byte and file-count quotas. Lexically overlapping writable
shares are rejected, even through different registered roots. Physical
mount aliases, hard links, externally modified content and filesystem
capacity must be verified at runtime; metadata alone cannot establish
strict quotas. Reuse one file share for multiple protocol Fluxes.

## 8B — Additive migration

Schema **15** adds empty upload sessions, transfer reservations, share/client
quota usage, mutation journal, SSH public-key enrollment, WebDAV property and
lock tables. File-share grants reside in the revisioned typed resource itself,
not a duplicated access-grant database. No files, chunks, secrets or raw lock
tokens are stored in SQLite. Disabling a client also revokes its SSH key
enrollments. Those enrollments are not yet exposed or usable.

Sessions pin Flux, share and storage identities/revisions, client and
credential identity, object and private staging identity, expected size and
optional SHA-256, committed offset and expiry. The mutation journal is
reserved for reconciliation across publication and metadata commit.
Runtime recovery, accounting, retention, atomic publication and lock
enforcement arrive in later phases. Metadata tables alone do not provide
those guarantees.

Older binaries cannot interpret schema 15. Preserve the updater's existing
schema-aware rollback guard. File contents live outside the database and
cannot be undone by restoring SQLite; no automatic rollback should restore
stale file-accounting state after publication.

## 8C — Configuration API

Use existing authenticated, authorized, CSRF- and revision-protected
management endpoints. Create storage resource `files-root` with a local or
mounted root and `writable:true` metadata, and create client `watch` first.
Then PUT `/management/v1/connectivity/maps-share`:

```json
{
  "expected_revision": 0,
  "definition": {
    "id": "maps-share",
    "name": "Maps",
    "kind": "file-share",
    "file_share": {
      "storage_id": "files-root",
      "prefix": "maps",
      "writable": true,
      "quota": {
        "max_bytes": 10737418240,
        "max_files": 1000,
        "max_pending_bytes": 1073741824
      },
      "grants": [
        {
          "client_id": "watch",
          "prefix": "regional",
          "effect": "allow",
          "operations": ["list", "stat", "read", "create"]
        }
      ]
    }
  }
}
```

Grant identities must already exist. An empty grant set denies all. Allowed
operation names are list, stat, read, create, overwrite, mkdir, rename, copy,
delete and rmdir. Read-only shares cannot grant mutation and have zero quotas.
The quota's optional max_client_bytes limits individual committed usage.
A client grant is an additional restriction, never a replacement for service
credential scopes or access policies.

PUT `/management/v1/flux-drafts/maps-files`:

```json
{
  "base_revision": 0,
  "expected_token": "",
  "definition": {
    "apiVersion": "conflux/v1alpha1",
    "id": "maps-files",
    "name": "Map file service",
    "type": "file-service",
    "runtime": "embedded",
    "enabled": true,
    "resourceRefs": ["maps-share"],
    "settings": {
      "share_id": "maps-share",
      "operations": ["list", "stat", "read", "create"],
      "max_file_bytes": 1073741824,
      "max_concurrent_transfers": 4,
      "max_duration_seconds": 3600,
      "idle_seconds": 60,
      "resume_retention_seconds": 86400
    }
  }
}
```

Exactly the share reference is required; the storage dependency is resolved
through the share. The validation API returns configuration_valid, activatable
(false), storage_tested/network_tested (false) and share/storage revisions.
Drafts are metadata only; activation is rejected and no desired enabled
revision can be saved through the direct store API. Empty historical catalog
drafts remain readable but are not valid typed configurations. Resumable
sessions are opt-in for HTTPS uploads only. No SFTP/WebDAV resume promise is
made. Protocol-specific host identity, credentials and listener settings
will be added in their corresponding phases. The full typed React editing
experience is scheduled for 8V; this checkpoint uses the protected API.

## Verification and next checkpoints

Preserve the previous historical native upgrade matrix and add the exact
Stage 7 schema-14 commit. Tests cover transaction rollback, retained
configuration, disabled capabilities, typed settings, duplicate fields,
wrong kinds, grants, quotas, resource dependencies and revision snapshots.
Run both Go Foundation and Native Deployment workflows before 8D–8F.

8D–8F implement secure directories, filesystem mutations and atomic staging.
8G–8I implement shared streaming, quotas and recovery. 8J–8L HTTPS; 8M–8O
SFTP; 8P–8R WebDAV; 8S–8U CDN coherence/security/observability; 8V–8X
typed console and native/final acceptance.
