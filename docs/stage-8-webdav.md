# Stage 8P–8R — WebDAV file services

Schema remains **15**. A WebDAV Flux is an embedded HTTP adapter, opt-in through
the existing `CONFLUX_ENABLE_FILE_SERVICES=true` deployment setting. It uses
the same approved storage roots, shares, per-client operation grants, live
revision checks, durable quota ledger, protected staging spool and atomic
publication engine as HTTPS File Service and SFTP. No second HTTP listener,
filesystem access layer, or database migration is introduced.

## 8P — configuration and admission

Use a normal managed HTTPS service listener with its existing server TLS
profile and optionally mTLS client trust profile. On that listener configure
one route with action `webdav`, for example:

```json
{"listener_id":"edge","host":"files.example.test","path_prefix":"/dav","flux_id":"dav-files","action":"webdav"}
```

The route is accepted only for an enabled typed WebDAV Flux. A WebDAV
definition cannot receive requests through ordinary read/write/invoke routes.
Other Fluxes cannot receive requests through a WebDAV route. The router
retains longest-prefix and exact-host priority even for encoded file paths;
there is no fallback to a broader DAV route if a stricter route wins.

Example typed definition:

```json
{
  "apiVersion":"conflux/v1alpha1",
  "id":"dav-files",
  "name":"WebDAV Files",
  "type":"webdav",
  "runtime":"embedded",
  "enabled":true,
  "resourceRefs":["files-share"],
  "settings":{
    "share_id":"files-share",
    "operations":["read","stat","list","create","overwrite","mkdir","rename","delete","rmdir"],
    "max_file_bytes":1073741824,
    "max_concurrent_transfers":4,
    "max_duration_seconds":3600,
    "idle_seconds":60
  }
}
```

Use an enrolled mTLS client certificate or an issued service client token.
Bearer works as usual. For DAV clients that support Basic authentication,
the username is the exact CONFLUX client ID and the password is its **issued
opaque service token**, not a management password. Basic is accepted only
on DAV routes over authenticated TLS, and cannot be combined with mTLS.
The existing client credential expiry, revocation and scope rules apply.
Configure policies for the exact `flux:dav-files` resource. GET, HEAD,
OPTIONS and PROPFIND require read scope; PUT, MKCOL, DELETE and MOVE require
write scope. Method selectors use the actual HTTP method. Share operations
still require explicit grants; stat is required for metadata and for
replacement/deletion type selection even during an authorized write request.

The configured route prefix retains the original strict route grammar.
Only DAV request paths accept exactly encoded UTF-8 names and interior
spaces; dot components, encoded separators, double encoding, ambiguous
spellings, protected paths and mount/symlink traversal remain denied. No
credentials are accepted from forwarded headers. Use end-to-end service TLS
or a transport that preserves the existing authentication boundary.

## 8Q — bounded discovery and downloads

| Method | Capability |
|---|---|
| OPTIONS | Supported method list; no unsupported DAV class advertised |
| PROPFIND Depth: 0 | Resource metadata |
| PROPFIND Depth: 1 | Resource and authorized direct children, up to 256 total |
| GET/HEAD | Stream managed files or a single byte range |

PROPFIND accepts an empty body (all live properties), allprop, propname or
explicit prop requests with a bounded XML parser. Unknown properties return
404 in their own propstat, while supported properties include resource type,
display name, size, modification time, weak ETag, content type and empty lock
discovery. Responses are XML 207 Multi-Status with escaped, share-relative
hrefs. Depth infinity/default, arbitrary XML directives or entities,
oversized discovery, and recursive listing are rejected. No filesystem names
or metadata outside the share grants are exposed. Directory listings use
the existing cursor/identity checks; an oversized listing fails rather than
silently returning a partial DAV collection.

Downloads use the same descriptor for metadata and content with no-store
and attachment-only disposition. Weak ETags are representation metadata,
not a cryptographic digest, and do not satisfy strong If-Match comparisons.

## 8R — writes and directory mutations

- PUT requires a fixed Content-Length, no content encoding, no partial
  write or transfer encoding. The entire upload is quota-reserved and
  staged, then published atomically. An overwrite requires the overwrite
  grant and an exact observed internal version; a changed target fails
  publication. If-None-Match: * provides create-only; If-Match: * requires
  an existing resource. Other conditional writes are rejected, not ignored.
- MKCOL creates an empty directory. DELETE removes a file or empty
  collection; recursive deletion is deliberately unavailable.
- MOVE is non-overwriting and supports files or empty directories only.
  Destination must be within the same HTTPS origin and same winning route.
  Both endpoints are re-admitted and both filesystem grants checked; the
  engine also requires create/mkdir permission at the destination. An
  existing destination fails even with the standard default overwrite flag.
- An interrupted PUT is canceled when still admitted; retained reservations
  and ambiguous publication are handled by the shared cleanup/recovery
  process. DAV uploads do not expose a resume interface.

This is a **bounded WebDAV subset**, not full RFC 4918 class 1 or 2 compliance.
COPY, PROPPATCH/dead properties, LOCK/UNLOCK and lock-token conditions,
recursive changes, chunked uploads and overwrite-MOVE are intentionally
not implemented. The reserved schema-15 lock/property tables remain unused:
locks must be enforced across all writers (including HTTPS and SFTP) before
advertising locking support. Generic filesystem copy is still disabled at
the shared transfer-manager activation boundary. Some OS-native DAV clients
may require these additional features; verify clients before deployment.

## Verification and next gates

Linux integration covers real TLS and Basic token framing, finite XML
discovery, escaped names, range streaming, conditional replacement,
same-origin MOVE, nonempty directory rejection, invalid encodings and
revocation. Additional parser and route tests verify XML bounds and
isolation of legacy routes. No change to the existing CDN cache design:
cache coherence/security/observability follow in 8S–8U, typed console and
native deployment acceptance in 8V–8X.
