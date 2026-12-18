# Stage 8V–8X — File Services console and acceptance

Stage 8 is implemented on schema **15**. No additional migration, service,
private key store, deployment process or updater endpoint is introduced in
this checkpoint. Deployment remains opt-in; the original CDN is read-only.
CI and acceptance on the target LXC remain separate verification gates.

## 8V — configure reusable storage and protocol Fluxes

1. Back up the database using the existing Update Manager/native process.
   For an existing schema-14 installation use the established schema-aware
   upgrade process; do not force a same-schema automatic update across the
   migration. The independent updater and signed release trust are unchanged.
2. Provision an exact approved local or mounted Linux directory owned by
   the appropriate service identity. Keep it separate from CONFLUX's
   database, Vault, updater, cache and staging directories. Check mount
   persistence and permissions as the unprivileged service user.
3. For writes, configure the deployment environment and restart CONFLUX
   through systemd, using the existing native deployment procedure:

   ```sh
   CONFLUX_ENABLE_FILE_SERVICES=true
   CONFLUX_STORAGE_ROOTS=/srv/conflux/files
   CONFLUX_WRITABLE_STORAGE_ROOTS=/srv/conflux/files
   CONFLUX_SFTP_BINDS=192.168.1.20:2222
   ```

   Use actual approved paths/IPs for the deployment. Preserve existing
   approved roots and listener settings; SFTP binds are needed only for
   SFTP. An exact writable root must also be approved for reads. Existing
   read-only deployments need none of these changes. A configured share
   cannot make an unapproved root writable. Ensure enough disk space for
   private staging and the final file.
4. In **Resources**, register the storage root and enable its write
   eligibility only when explicitly approved. In **File services**, create
   a share: select the root, specify an optional exact relative prefix,
   choose read-only/writable, supply logical byte/file/pending/per-client
   quotas and add per-client path grants. A blank grant prefix encompasses
   the share. Explicit deny wins. The share does not create directories.
   Avoid overlapping writable shares and external writers.
5. Create enabled machine identities in **Clients**. Grant exact Flux
   credential scopes and corresponding allow policies in **Access policies**.
   Share grants are a separate requirement, not substitutes for identity,
   credential or policy admission. Use a distinct service credential
   rather than a management password.
6. From **File services** or **Fluxes**, create HTTPS, SFTP or WebDAV
   drafts. Select the share, operations, max file bytes, transfer
   concurrency, duration and idle timeout. HTTPS additionally supports
   an explicit resumable-upload retention window. SFTP requires a
   literal approved bind and pinned SSH host-key reference/version.
   No file service uses editable transformation pipelines or arbitrary
   secret references. Validate the draft, review share/storage revisions,
   activate, and inspect desired versus observed runtime state.
   Validation is configuration-only, not a storage or live network probe.
7. For HTTPS and DAV, configure the existing service HTTPS listener,
   TLS profile and optional mTLS trust. HTTPS File Service uses distinct
   read and write route prefixes; WebDAV uses the single `webdav` route
   action, with read/write scope selected by method. SFTP binds separately
   and does not require an HTTP route. Preserve the existing Nginx
   management reverse proxy; use direct trusted service TLS or a transport
   preserving the established service authentication boundary. Do not
   forward untrusted identity/TLS claims or expose the updater socket.
   Preview routes without initiating traffic.

## 8W — SSH identities, diagnostics and recovery

In **Vault**, import the Ed25519 server private host-key file using
**Import SSH host key**; the dedicated type validates its material.
Grant the intended SFTP Flux access, pin the current version, and verify
the public host fingerprint out of band before connecting. Private client
keys stay on the client. In **Clients → SSH keys**, enroll one plain
Ed25519 public key with a lifetime and exact read/write SFTP Flux
scopes; revoke when no longer needed. The client must be enabled and
recent human reauthentication may be required for sensitive changes.
On host key rotation explicitly repin the Flux; do not silently trust a
changed server identity.

File services shows bounded process-local protocol counters, active
operations, publication uncertainty and cleanup health, plus the durable
pending/dirty/reconciliation ledger. Share **Status** shows current
limits, revisions and persisted usage. **Check inventory** is an explicit
read-only bounded measurement of a writable share with no outstanding
work; it never resets the ledger. A non-measured or drift result is not
a successful reconciliation. Stop external writes before checking.
Review the documented recovery process and backups before resolving
uncertain publications offline. Never remove reservation or journal
rows simply to unblock quota. CDN HTTP activity exposes local publication
invalidation notifications separately from manual purges.

## 8X — acceptance checklist

Run both Foundation and Native Deployment CI workflows. The typed
serialization tests, mocked browser smoke and existing Go integration
tests are complementary, not substitutes for a real target test. Before
production exposure, perform the following on a disposable share and
test identity on the target LXC:

| Area | Expected result |
| --- | --- |
| Default disabled | Existing HTTP, CDN, management, updater and pipelines continue to operate; file runtime unavailable and no SFTP bind |
| Deployment opt-in | Only exact approved roots and configured SFTP binds are usable; protected roots/ports refused |
| HTTPS | Read, stat, list, fixed-length upload, explicit-version overwrite and range download; compare source/received SHA-256 |
| Interrupted transfer | Cancel or resume HTTPS from acknowledged durable offset using the same credential; restart and verify cleanup/recovery without partial published files |
| SFTP | Verified host key; Ed25519 login, upload/download and permitted mkdir/rename/delete; disconnect mid-write does not publish a partial file; revoked identity denied; no shell or forwarding |
| WebDAV | Verified TLS and scoped token or mTLS; OPTIONS, PROPFIND Depth 0/1, GET/HEAD/range, PUT, MKCOL, non-overwriting MOVE, DELETE; reject unsupported methods/depth |
| Cross protocol | Publish via one protocol and read through the others; identical bytes and quota usage; deny unauthorized path across all protocols |
| Quota and scope | Quota, concurrency, per-client pending restrictions and live revision/credential changes fail closed; deny beats allow |
| Storage security | Symlink, reserved staging, traversal, unapproved mount and unsafe name attempts fail; no private files or secret values in diagnostic responses |
| CDN coherence | Populate local whole-object and segment cache; publish/rename/delete via each protocol, verify new requests never use stale local contents; remote cache remains on its own freshness policy |
| Operational UI | Validate draft without side effects; observe transfer counters and ledger, run explicit inventory, verify no unexpected dirty/unresolved state; rotate/revoke a disposable SSH identity |
| Deployment/update | Verify a signed schema-compatible upgrade and rollback procedure, existing management reverse proxy and readiness; verify schema 15 and persisted configuration |

Use the detailed [HTTPS interface](stage-8-https.md), [SFTP guide](stage-8-sftp.md),
[WebDAV guide](stage-8-webdav.md), [transfer engine](stage-8-transfer-manager.md)
and [coherence/recovery reference](stage-8-coherence.md) for exact protocol
contracts. Test large files above the usual small fixture sizes and measure
actual LXC throughput; CI does not certify every filesystem, NAS, proxy or
client implementation.

Limitations remain intentional: no FTP/FTPS, shell, recursive deletion,
managed COPY, WebDAV locking/dead properties or full DAV compliance;
only HTTPS supports resumable upload sessions. Logical quota is not an OS
quota or a guarantee against external writes. Uncertain durable publication
requires operator-controlled reconciliation. Local invalidation is
conservative across CDN Fluxes; remote-origin caches retain their own
freshness semantics.
