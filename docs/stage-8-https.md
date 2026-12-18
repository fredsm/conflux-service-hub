# Stage 8J–8L — HTTPS File Service

Schema remains **15**. Only HTTPS File Service is implemented at this gate;
SFTP and WebDAV are still unavailable. The existing service-plane HTTPS listener,
Vault TLS/mTLS, credential policies and embedded executor are reused. Management
and updater listeners are unchanged.

## Deployment opt-in

The default remains read-only CDN and existing Fluxes. On a Linux deployment
with a trusted local private state directory, configure:

```sh
CONFLUX_ENABLE_FILE_SERVICES=true
CONFLUX_STORAGE_ROOTS=/srv/conflux/maps
CONFLUX_WRITABLE_STORAGE_ROOTS=/srv/conflux/maps
```

The equivalent flags are `--enable-file-services`, `--storage-roots` and
`--writable-storage-roots`. The writable roots must be an exact subset of
approved roots; a writable metadata flag does NOT grant OS permission. The
service user needs appropriate permissions. Read-only shares may use an
approved non-writable root. The opt-in initializes the protected transfer spool
under the database directory, runs recovery before activation, and schedules
bounded expiry/cleanup sweeps. Failed initialization fails opt-in startup;
existing deployments without opt-in acquire no spool or write access.

Configure a typed share, grant operations, create an enabled client, issue a
service bearer credential or enroll a trusted mTLS certificate, and allow the
desired exact Flux scopes in client access policies. Activate the typed
`file-service` draft using the management API. The full typed management editor
remains 8V. Configure two distinct service routes (same Flux ID):

- e.g. `/files/read` action `read`, GET/HEAD.
- e.g. `/files/write` action `write`, POST/PUT/PATCH/DELETE.

The route must be admitted by an actual CONFLUX HTTPS listener; forwarded
credentials or forwarded TLS claims are not accepted. A reverse proxy must
preserve the required authenticated transport boundary; do not expose
management or updater endpoints as service listeners.

## 8J — read interface

Paths below are relative to the configured read route. The object path is
supplied as a single URL query parameter `name` rather than a dynamic URL
segment. This preserves the gateway's strict canonical route grammar while
allowing exact UTF-8 names through a single query decoding step. Literal
percent characters, traversal, encoded separators that decode to invalid
names, reserved staging names, duplicate parameters and ambiguous paths remain
rejected by the shared storage grammar. A slash denotes a virtual directory
separator; spaces can be percent-encoded.

| Method and endpoint | Behavior |
|---|---|
| GET /object?name=regional/map.pmtiles | Stream attachment with length and File-Version |
| HEAD /object?name=regional/map.pmtiles | Same metadata without body |
| GET /object?name=regional/map.pmtiles plus Range | One byte range; 206 or 416 |
| GET /stat?name=regional | Directory or file metadata |
| GET /list?name=regional&limit=64 | Bounded authorized entries and next_cursor |

List requires list on the directory and stat on disclosed children. The opaque
cursor is tied to the client credential and Flux/share/storage revisions,
directory identity/version and this process; changed directories or restart
require a fresh listing. Cursor is returned unchanged as the `cursor` query
parameter. Query parameters contain share-relative paths, never host paths.

The adapter uses a single descriptor for metadata and bytes. Downloads are
attachment-only with no-store and no MIME sniffing. A failed midstream delivery
aborts the response rather than emitting JSON after binary bytes.

## 8K — upload and directory mutation interface

Relative to the write route:

- PUT /object?name=regional/map.pmtiles with a fixed Content-Length and raw body.
  Default is create-only. For an explicit overwrite, supply `File-Version`
  containing the opaque version read from the object response or stat result.
  Optional `Upload-SHA256` contains 64 hexadecimal characters.
- POST /mutate with JSON `{"operation":"mkdir","name":"regional"}`.
  Supports mkdir, rename (requires destination), delete and rmdir. Both rename
  paths require grants. Copy remains unavailable until managed two-path
  admission/accounting is implemented and is rejected at activation.

Writes use the shared reservation, private spool and atomic publication path.
Raw uploads are internally chunked; one-shot PUT is not a resumable request.
Do not rely on ordinary HTTP conditional headers for replacement; File-Version
is the explicit overwrite precondition. Requests with standard conditional
write headers are rejected. No file content or credentials enter the journal.

## 8L — resumable sessions

Set a positive resume_retention_seconds in the typed HTTPS settings.

| Request | Result |
|---|---|
| POST /uploads with JSON name, expected_bytes, optional sha256 and expected_version | 201 with id and durable offset |
| PATCH /uploads/{id}/chunk | Fixed Content-Length 1..64 MiB and Upload-Offset |
| POST /uploads/{id}/status (empty body) | Current session state and durable offset |
| POST /uploads/{id}/commit (empty body) | Atomic publication, size, version and SHA-256 |
| DELETE /uploads/{id}/cancel (empty body) | Cancel and release staging reservation |

Status uses POST intentionally to keep upload-session identity and ownership on
the exact write route and write scope; it does not publish a file. The same
credential identity, Flux and share/storage revisions are required for session
access. Rotating to another credential cannot resume someone else's session.
The adapter refreshes network I/O deadlines within the overall request
deadline. Fixed-length bodies only, no transfer encoding or trailers, no
payload decompression or multipart forms. Per-request and retained-session
deadlines are enforced by the manager. A disconnect after an acknowledged
checkpoint can resume from the returned durable offset; incomplete chunks
are not acknowledged. Pending quota is retained until cleanup; uncertain
publication remains blocked pending later operator reconciliation.

## Verification

Linux live listener integration exercises bearer credential admission, actual
TLS, create/overwrite, byte ranges, session ownership, directory pagination,
mutation and credential revocation. Existing transfer recovery tests remain.
SFTP follows 8M–8O, WebDAV 8P–8R, cache coherence and observability 8S–8U.
Stage 7 caches remain unchanged; do not treat this checkpoint as full
cross-protocol cache invalidation or production acceptance.
