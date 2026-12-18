# Stage 8M–8O — SFTP

The SFTP Flux is an opt-in embedded SSH server using the existing transfer
manager, filesystem scopes, quota reservations and mutation journal. No SSH
shell, command execution, agent, tty, tunneling, TCP forwarding, password,
keyboard-interactive authentication or SSH certificates are offered. HTTPS
and CDN services continue on their established listener architecture.
Schema remains **15**; enrolled public keys use its existing client_ssh_keys
table and host identity uses encrypted Vault records.

## Dependency gate

The Go build baseline is now 1.26 (CI, native and release workflows).
The SSH implementation uses x/crypto v0.60.0 and pkg/sftp v1.13.13,
which includes the upstream fix for GO-2026-7077 (request-server pipelining
race). Older versions are deliberately not used for a newly exposed service.
No Go toolchain is needed on the native LXC installation.

## 8M — provision machine identity and host key

Create an enabled client and Ed25519 client key using existing SSH tooling.
Only a plain Ed25519 public key is accepted by the protected management API:
`POST /management/v1/clients/{id}/ssh-keys`.

```json
{
  "label": "Watch",
  "public_key": "ssh-ed25519 <public-key>",
  "scopes": [
    {"resource":"flux:sftp-files","action":"read"},
    {"resource":"flux:sftp-files","action":"write"}
  ],
  "expires_in_seconds":86400
}
```

Use GET of the same collection to list, and DELETE with
`/{fingerprint}` to revoke. Fingerprints in API paths are lowercase hex
SHA-256 of the SSH public key blob. Private client keys never enter CONFLUX.
Disabling the client revokes its key enrollments; scopes, client status, key
expiry/revocation and policy are checked on operations throughout a session.

Existing policy actions remain read/write. SFTP maps read/stat/list to
GET/read, create/overwrite to PUT/write, mkdir/rename to POST/write, and
delete/rmdir to DELETE/write. These are policy method selectors, not HTTP
requests. Explicit client-specific share grants are still required.

Generate a separate Ed25519 server key (e.g. `ssh-keygen -t ed25519 -N ''`)
in a secure operator location. Import the **private key as a JSON string**
into the protected Vault API using record type `ssh-host-key`. Grant this
record only to the intended SFTP Flux ID using the existing Vault grant
endpoint. The dedicated type is validated and cannot be returned by generic
Flux secret resolution. Pin the record's current version; the runtime checks
its grant and revision on admission and operations, including live revocation.
Verify the host public key/fingerprint out of band on every client; do not
disable host-key checking. After a host key rotation activate a new Flux
revision pointing to the new version.

## 8N — listener and Flux

Example deployment settings, in addition to normal CONFLUX configuration:

```sh
CONFLUX_ENABLE_FILE_SERVICES=true
CONFLUX_SFTP_BINDS=192.168.1.20:2222
CONFLUX_STORAGE_ROOTS=/srv/conflux/files
CONFLUX_WRITABLE_STORAGE_ROOTS=/srv/conflux/files
```

The exact approved bind addresses are reserved against HTTP listeners,
management and probe binds; existing registered HTTPS/HTTP binding conflicts
fail opt-in startup instead of displacing an existing service. Use a concrete
IP address and nonprivileged port (1024–65535). Protect via firewall and private
network as appropriate. The deployment setting must be present before
activation, and the port is opened only by an enabled SFTP Flux. There is no
new SSH route in the HTTP router, and the separate Nginx reverse proxy remains
unchanged; connect directly to the authorized SFTP address.

Example typed definition:

```json
{
  "apiVersion":"conflux/v1alpha1",
  "id":"sftp-files",
  "name":"SFTP Files",
  "type":"sftp",
  "runtime":"embedded",
  "enabled":true,
  "resourceRefs":["files-share"],
  "secretRefs":["vault://ssh-host"],
  "settings":{
    "share_id":"files-share",
    "operations":["read","stat","list","create","overwrite","mkdir","rename","delete","rmdir"],
    "bind":"192.168.1.20:2222",
    "host_key_ref":"vault://ssh-host",
    "host_key_version":1,
    "max_file_bytes":1073741824,
    "max_concurrent_transfers":4,
    "max_duration_seconds":3600,
    "idle_seconds":60
  }
}
```

A session is authenticated using the exact client ID as SSH username.
Example: `sftp -P 2222 -i /path/to/client_key watch@192.168.1.20`.

## 8O — file operations and limits

- Read handles pin the opened object's version; each bounded random-access
  read reopens a scoped descriptor, checks that version, and reauthorizes
  the client. Changes during a transfer fail closed.
- Directory listing is paginated and filtered by the current list/stat grants.
  Paths are virtual POSIX paths; SFTP's conventional relative paths and dot
  components are normalized by the protocol library inside the virtual share.
  The shared descriptor-scoped filesystem engine still rejects unsafe names,
  links, mount traversal, reserved staging and inaccessible paths.
- Uploads use write-only sequential create/truncate handles. Since SFTP has
  no guaranteed final size at OPEN, each next write reserves incremental
  quota and physical capacity before staging. Only acknowledged contiguous
  offsets and a successful CLOSE commit the final file. Loss of connection,
  a failed write, or denied commit aborts rather than publishing partial
  bytes. Uncertain publication retains its reservation for reconciliation.
- Overwrite requires the separate overwrite operation and stat permission to
  pin the current version. No append, random writes, mixed read/write handles,
  sparse writes, in-place updates, server-side copy, symlink/hardlink creation,
  chmod/chown, client-specified timestamp changes, or overwrite-rename
  extensions. Standard non-overwriting rename, mkdir, rmdir and delete are
  implemented. Use sequential transfers (disable client concurrent write or
  resume/append modes); non-contiguous offsets are rejected.
- Connection, authentication, packet and handle counts are bounded. One SSH
  session channel per connection, one SFTP request in flight in wire order;
  this intentionally trades peak pipelined throughput for a simple bounded
  publication boundary. Transfer duration and idle limits apply. Session
  close and process shutdown release resources; the existing manager sweeper
  handles expiry and crash recovery.

## Verification

Linux integration tests cover host-key-pinned SSH, key-only admission,
incorrect username/password denial, incremental reservations, atomic writes,
directory operations, versioned reads, interrupted transfers and live key
revocation. SFTP uses the same schema-15 storage ledger as HTTPS.

SFTP does not change CDN cache behavior (8S–8U) or activate WebDAV
(8P–8R). Full typed management editor and native LXC protocol acceptance
remain later gates. Because this checkpoint adds a Vault record kind and
SFTP-specific settings to schema 15, review/disable its new capabilities
before downgrading to a binary that predates SFTP rather than assuming
same-schema downgrade supports the new definitions.
