# Stage 13P–13R — local database maintenance and operational recovery

Schema remains **26**. No new management listener, network export, privileged helper,
or updater behavior. Run commands as the native Core account (`conflux`), using the
installed executable and exact configured database and Vault paths.

## 13P — diagnostics

```sh
sudo -u conflux /opt/conflux/current/conflux --database=/var/lib/conflux/conflux.db --maintenance=check
sudo -u conflux /opt/conflux/current/conflux --database=/var/lib/conflux/conflux.db --maintenance=checkpoint
```

Check runs SQLite integrity and foreign-key checks in a read transaction,
reporting schema, journal mode, page count, free pages and page size (no row
values or diagnostic SQL). It does not migrate or repair; prefer a quiet period
because integrity scans may be expensive. Checkpoint uses PASSIVE only; readers
are not expelled, and busy or incomplete counts are normal under load. No
TRUNCATE, REINDEX or in-place VACUUM is performed. The authenticated existing
observability endpoint includes lightweight page/freelist statistics when available.

## 13Q — operational backup and recovery

Create a private, local, non-symlink backup parent (mode 0700, owned by conflux)
outside published service/storage roots. Use a fresh destination name each time.

```sh
sudo install -d -o conflux -g conflux -m 0700 /var/lib/conflux/operational-backups
sudo -u conflux /opt/conflux/current/conflux --database=/var/lib/conflux/conflux.db --maintenance=backup --maintenance-destination=/var/lib/conflux/operational-backups/db-001
sudo -u conflux /opt/conflux/current/conflux --database=/var/lib/conflux/conflux.db --maintenance=backup --maintenance-kind=recovery --maintenance-confirm --maintenance-destination=/var/lib/conflux/operational-backups/full-001
sudo -u conflux /opt/conflux/current/conflux --maintenance=verify --maintenance-source=/var/lib/conflux/operational-backups/full-001
sudo -u conflux /opt/conflux/current/conflux --maintenance=restore --maintenance-confirm --maintenance-source=/var/lib/conflux/operational-backups/full-001 --maintenance-destination=/var/lib/conflux/operational-backups/restore-001
```

If `CONFLUX_VAULT_KEY_DIR` is overridden, pass its exact value with
`--vault-key-dir` where relevant. A database-only bundle contains the consistent
SQLite snapshot including committed WAL writes, and no key files. A recovery
bundle also includes every registered Vault key, matched against the snapshot's
fingerprints. Database-only recovery requires the corresponding independently
protected historical key directory. Recovery is sensitive: DB and keys together
can disclose Vault contents. Keep full bundles on encrypted, access-restricted
storage with secure off-host copies; never publish them in the CDN or ordinary
artifact repository. Manifest SHA-256 verifies accidental corruption, not
authenticity against an attacker who can replace both manifest and contents.
Verification checks SQLite integrity, schema, key registry and fingerprints,
not every encrypted record's plaintext or end-to-end service correctness.

Publication uses a private temporary directory, file sync, no-replacement rename,
and directory sync on a local filesystem supporting renameat2. A reported
sync error after publication requires manual verification before reuse; do not
assume the destination is absent. Restore only prepares a verified new directory
with `conflux.db` and `conflux.db.vault-keys`; it never overwrites live state.
To activate, plan a maintenance window, stop Core and prevent updater activity,
preserve the current database, WAL/SHM sidecars and complete Vault key directory,
and reconcile separately backed-up native configuration and external state.
Deploy the staged database and matching keys at their original configured
locations with correct ownership/modes after moving old state aside, never
mix old WAL/SHM files with restored DB. Verify before restarting; keep old state
for reversal. Do not use a stale DB with a newer application/schema, and do not
change the common DB path without accounting for state-directory-relative spools.
A full disaster recovery additionally needs a protected copy of
`/etc/conflux/common.env`, `conflux.env`, deployment configuration, TLS credentials,
software lifecycle signing keys, external payloads and required content/spools.
These are intentionally not collected automatically; capture them offline with
Core and updater stopped for cross-file consistency. Operational backups are
independent of the updater's own schema rollback snapshots, whose retention and
activation logic remain unchanged.

## 13R — retention and scheduling

Optional Core environment settings (restart required):

| Setting | Default | Range |
|---|---:|---:|
| CONFLUX_EVENT_RETENTION | existing event ring capacity | 1–10000 |
| CONFLUX_TRACE_RETENTION | 2048 | 1–10000 |
| CONFLUX_REMOTE_RECEIPT_RETENTION_HOURS | 24 | 24–720 |
| CONFLUX_SQLITE_CHECKPOINT_MINUTES | 0 (disabled) | 5–1440 or 0 |

The receipt setting applies only to terminal remote GET/HEAD operations; normal
60-second expiry of active tasks, authorization fences and 1024-row global
capacity remain intact. Longer retention can reach capacity sooner. Security
audit and signed deployment lifecycle receipts are not pruned. Events/traces
are independent in-memory rings, not durable audit history. Host journal
retention is managed separately by systemd-journald policy; no automatic host
log deletion. Transfer cleanup remains based on its existing share lifetime
and spool rules; CDN cache uses configured TTL and size limits. Software artifact
retention remains reference-aware, previewed and explicitly approved with live
reference recheck; neither published nor deployment/rollback referenced bytes
are automatically deleted.

The optional checkpoint runs in the existing recovery supervisor, with bounded
context, no overlapping schedule and cancellation during shutdown. Normal
SQLite auto-checkpoint remains enabled; no default extra background I/O.
Use an operator-controlled native timer for periodic check/backup and independent
off-host verification, with a new destination per run and explicit key export
approval. Keep at least one verified usable disaster recovery set and its matching
native configuration before manually pruning older backup generations; never
automatically delete operational/updater backups, external assets or Vault keys.

## Acceptance

On Debian 13 LXC: check against representative DB, test passive checkpoint with
active readers, verify DB-only and recovery bundles (including rotated keys),
perform isolated staging and clean-service boot with recovered data, reject
corruption and missing key, test no-clobber and insufficient disk, opt-in
checkpoint and bounded shutdown under load. Repeat both CI workflows before
proceeding.
