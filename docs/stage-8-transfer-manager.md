# Stage 8G–8I — shared transfer, quota and recovery foundation

The Transfer Manager is a protocol-independent internal component. Stage 8G–8I
does not register a new Flux runtime, activate network listeners or change the
management API. The next adapter checkpoint will construct the manager from
the trusted application state directory and approved writable storage roots,
schedule its sweep, and own shutdown. Constructing the manager takes an exclusive
spool lock; recovery runs before it accepts requests.

## 8G — transfer lifecycle

- An adapter must supply a server-established principal, credential identity,
  protocol, pinned Flux/share/storage revisions and a live authorization guard.
  SQLite independently checks the desired configuration, operations, grants and
  credential expiry/revocation. The supplied guard must verify actual admission,
  credential scope and active runtime lease; the manager itself never authenticates.
- Upload sessions reserve the declared size, use random identifiers and receive
  exact, sequential chunks (up to 64 MiB) with a 64 KiB streaming buffer.
  An optional expected SHA-256 is checked against the entire staged object before
  publication. Only an authenticated owner may inspect, append, cancel or commit.
- Reads use the secure Stage 7/8D filesystem scope and bounded range streaming,
  rather than loading whole objects into RAM.
- Deadline and authorization checks bracket streaming I/O and publication.
  The transport must bound blocked reader/writer calls and enforce body framing;
  this layer intentionally never starts a goroutine to interrupt arbitrary I/O.
  Per-operation maximum duration and idle limits are distinct from retained session
  lifetime. Process-wide active calls are bounded at 64.
- Directory metadata changes (mkdir, rename, delete, rmdir) use the same
  journal. The low-level secure copy primitive exists; managed copy admission
  and accounting are deferred until a protocol adapter can bind both paths.

## 8H — quota and capacity

- Schema 15 remains unchanged. The existing reservation, quota, per-client
  usage and mutation journal tables are used; a private platform setting pins
  the measured share identity (device, inode and mount).
- Initial inventory counts committed logical file bytes and directory/file
  entries, excludes the verified internal staging directory, rejects unsafe
  entries and is bounded to 100,000 entries and 64 levels.
- Writable shares must be managed exclusively by CONFLUX. External changes,
  alias mounts and physical remounts require explicit reconciliation; distinct
  storage IDs on the same kernel device are conservatively refused, even
  when they might be legitimate disjoint roots. One storage resource may
  contain disjoint writable shares.
- Quotas include in-flight reservations. Overwrites reserve the full new size
  before crediting the previous size when published. Share usage tracks deletion;
  per-client charges are conservative cumulative allocations because schema 15
  has no per-object ownership index. Deletes and replacements do not refund
  client charges. No automatic ownership reassignment is attempted.
- Free-space checks reserve twice the pending bytes against both the spool and
  destination filesystem, retaining the larger of 128 MiB or 5% of each volume.
  This deliberately overestimates required space and may reject otherwise viable
  transfers; it protects against double allocation during atomic publication.
  There are hard process-wide bounds of 1,024 outstanding reservations and
  1 TiB reserved bytes (plus stricter configured limits).
- A durable dirty flag and prepared journal are recorded before the filesystem
  mutation. Publication finalizes share usage and client charges in one SQLite
  transaction. Unknown outcomes keep the quota dirty and reservation intact.

## 8I — interruption and restart

The durable spool is outside every approved content root, under the excluded
state directory. Linux descriptor-relative open, private permissions, single-link
regular files, ownership checks and directory fsync protect staging. File data
never enters SQLite. The spool and anonymous same-filesystem publication inode
require extra disk space during finalization; CDN cannot see either partial file.

Only HTTPS sessions with a configured retention interval are resumable. Each
accepted chunk is fsynced before its offset advances in SQLite. Restart truncates
any unacknowledged tail; a missing/short spool never becomes a completed object.
Canceled, expired and non-resumable interrupted sessions are cleaned and their
reservations released only after cleanup. Startup removes only verified orphan
spool files. A bounded sweep expires idle sessions and prunes old completed
metadata; committing sessions are never automatically replayed or canceled.

If a crash occurs after the prepared journal but before the outcome is durable,
the journal becomes reconcile-required and writes to that share remain blocked.
Explicit operator reconciliation and typed diagnostics are future checkpoints.
The low-level reader and CDN remain unchanged; cache invalidation on successful
mutations is intentionally deferred to the CDN-coherence checkpoint.

Unsupported filesystems/platforms must fail closed; no named partial-file
fallback or relaxed mount policy is added. Linux integration tests cover restart,
exact offsets, short chunks, range reads, quota reservation and release,
publication and the unresolved journal recovery barrier.
