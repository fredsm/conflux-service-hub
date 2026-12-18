# Stage 8D–8F — Secure filesystem engine

Schema **15** is unchanged. All three file-service protocol capabilities
remain unavailable and the core still uses the existing read-only
constructor. No HTTP file-service route, SSH listener, WebDAV method,
durable quota manager, or upload recovery task is activated.

## 8D — Directory and metadata scopes

Trusted runtime code can prepare a share-scoped `storage.FileScope` through
`Service.PrepareFiles`. The scope pins the managed storage/share IDs and
revisions; the required operation authorizer is responsible for rechecking
live service admission, credentials, grants and revisions. Metadata alone
does not authorize an operation. Filesystem names are canonical, relative
UTF-8 bytes, with interior spaces supported; no URL decoding, path cleaning
or Unicode normalization takes place. Reject dot segments, empty segments,
control/format characters, ambiguous separators/percent encodings,
ambiguous trailing dots and whitespace, and the reserved staging segment.
The existing CDN ASCII URL grammar is not expanded.

Linux uses descriptor-relative openat2 with beneath-root, no symlink,
no magic-link and no nested-mount crossing constraints. In addition to the
full-path secure open, a bounded component spelling check rejects alternate
case/normalization aliases that could otherwise bypass a path grant on a
case-folding filesystem. Regular files must have exactly one link.
Directories are allowed only by directory/metadata operations; devices,
FIFOs, sockets and symlinks are never disclosed or opened for data I/O.
Mounted roots must still be distinct live mount points.

Listings support up to 128 entries per page. A bounded 4096-entry directory
scan and encrypted, authenticated continuation cursor are scoped to the
directory name and observed version. Stale/tampered cursors fail closed.
Each disclosed child requires its own stat grant; rejected/unsafe entries
are omitted. Direct exact-name checks are bounded to 64 components and
16384 examined names per resolution. Large directories that exceed these
initial budgets fail with a limit error rather than consuming unbounded
resources. Future indexed paging can lift the listing limit.
Read scopes share the Stage 7 reader budget; directory and writer budgets
are independent (64/16 and 32/8 global/per-resource respectively).

## 8E — Mutations

The separate `NewServiceWithWritableRoots` constructor accepts an exact
subset of deployment-approved roots. Even then, a writable registry
resource, writable share, live operation authorization and mandatory
reservation callback are all required. The existing `NewService` grants
no write scope. Environment/systemd provisioning will be integrated in
the deployment checkpoint. This stage introduces the internal reservation
contract; quota storage, capacity accounting and recovery are 8G–8I,
not implemented by this checkpoint.

Operations: mkdir, delete regular single-link files, remove empty
directories, rename regular files and empty directories without replacing
an existing target, and stream-copy regular files through the atomic writer.
Copy requires source read and destination create grants as well as copy
authorization for both endpoints. Rename requires both endpoint rename
authorization and destination create/mkdir. Populated directory rename,
recursive removal and cross-share/filesystem moves are deliberately not
implemented, because descendants require separate authorization. No
chmod/chown, link creation or arbitrary filesystem operations are exposed.

The process serializes publication and mutations and rechecks root and
parent inode/mount identity, destination version and operation permission.
The writable area must be operator-controlled with no untrusted external
writers/renamers or alternate writable mount aliases. Linux rename/unlink
do not provide an atomic compare-and-swap against arbitrary external
namespace changes. The checks and in-process serialization do not claim
isolation from independent privileged processes. Physical alias detection,
durable reservations and real NAS compatibility are subsequent acceptance
work.

## 8F — Atomic writer

The writer reserves capacity before allocating an anonymous same-filesystem
O_TMPFILE inode. It streams at most the expected byte count, refuses
incomplete/oversized/canceled transfers and checks the exact old version for
an explicit replace. Commit rechecks authorization, root, parent and
target, syncs data, then publishes using atomic linkat for an absent target
or a private completed hard link plus renameat2 for replacement. The
internal .conflux-staging directory must be private (0700) and service-owned.
Directory sync completes publication durability. If a syscall or later
accounting/sync leaves publication uncertain, return the dedicated
reconciliation error; never silently retry or assume abort. Close aborts
an uncommitted anonymous stage, and the reservation outcome is delivered
once. Existing CDN descriptors retain their previous inode; fresh lookups
use the new version. The reserved namespace is rejected by CDN object
validation, root approval and scoped file operations, including alternate
case spellings. Anonymous partial data has no path at all.

The engine does not fall back to visible temporary files, unsafe rename,
or a backend lacking the required kernel/filesystem guarantees. Some NAS
filesystems do not support O_TMPFILE/link publication or directory sync;
read/list may still work, but writes fail closed rather than losing
atomicity. Test each mounted backend on the actual LXC before offering
writable access. Operator-approved aliases must never target staging.
Anonymous incomplete transfers are discarded on process exit; durable
resumable staging, integrity checks, quota enforcement and orphaned complete
publication-link reconciliation are pending 8G–8I.

## Tests

Linux unit tests cover bounded listing and encrypted cursors, child grants,
Unicode/space filenames, traversal, symlinks, hardlinks, special files,
CDN staging fencing, directory operations, no implicit overwrite, copy,
stale versions, cancellation/revocation, parent replacement, and preservation
of admitted CDN read descriptors through atomic replacement. Atomic tests
skip only explicitly unsupported anonymous staging backends; native
acceptance on an actual supported Linux filesystem remains necessary.
Non-Linux builds fail closed for file scopes. No new external Go dependency.

Run both CI workflows before Stage 8G–8I.
