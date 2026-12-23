# Stage 13Z — standalone migration and guarded activation

Schema remains **26**. No release is authorized until 13AA and both CI gates pass.

- Signed format-1 manifests now declare update protocol 1, migration protocol 1
  and minimum source schema 3. The independent updater understands the protocol,
  not a compiled maximum Core schema. Legacy manifests are same-schema only;
  unknown or partial protocols, downgrades and insufficient source schemas fail.
- Staging verifies the signature and archive digest, extracts Core and the
  candidate migrator, and compares both files before reuse. Core release builds
  default to strict existing-database startup; unsigned development builds
  retain the explicit legacy bootstrap path.
- After verifying running database identity, the updater stops Core and makes a
  consistent SQLite backup including committed WAL data. It creates a private
  disposable copy with matching Vault keys. The candidate migrator runs through
  a short-lived restricted systemd unit as the separate non-login
  `conflux-migrate` user. No persistent migrator service or listener exists.
  The unit uses read-only system protection, a writable staging directory,
  private temporary storage, restricted address families and no capabilities.
  If the sandbox or account is unavailable, activation fails closed.
- The updater checks plan, migrate and validate reports against the signed
  target, sequential steps, integrity, preservation and Vault verification.
  Same-schema modern upgrades validate the copy but never replace the live DB.
  Schema-changing upgrades promote the verified copy, with original ownership
  and mode 0600, using a same-filesystem rename. The old DB/sidecars are kept
  in a private `.conflux-recovery-*` directory alongside the database; the
  original consistent snapshot remains in the updater's backup directory.
- Durable journal records migration, database promotion, release switch,
  start and readiness. Before publishing a new Core symlink, a write fence
  is recorded for changed-schema upgrades. A same-boot interruption before
  the fence permits restoration of the verified source backup; after the
  fence or after a reboot, the updater stops Core and requires manual
  recovery without overwriting the live database. Same-schema rollback
  switches the binary without restoring the database.
- UI shows the protocol and compatibility; scheduled install remains
  same-schema only. Explicit install is required for schema-changing updates.

The installer creates the dedicated UID and root-owned workspace parent;
upgrading the existing v0.0.5 updater requires the trusted 13AA transition
to provision these. A custom Vault key directory must be explicitly available
to the updater via CONFLUX_VAULT_KEY_DIR; missing or mismatched registered keys
fail validation. Only use a quiescent installation with no external SQLite
writers. The current sandbox is not a VM and LXC support for its systemd
restrictions must be validated. Retained original database files require
operator-managed disk capacity; do not delete until recovery is verified.
Interrupted staging can leave a private workspace containing copied keys;
inspect and securely remove it only when no migration unit is active.
The new native Core unit has a persistent activation guard; the updater holds
its marker before any database replacement and restores it on unsafe failure.
13AA must install this guard on existing installations before enabling the
new updater. After a host power loss during promotion, inspect the journal
and backups locally before restarting Core.

CI includes historical native upgrades, modern same-schema staging and
rollback, future-schema manifest negotiation, invalid report rejection,
and simulated interruption before and after the write fence. 13AA adds
secure independent updater replacement and the signed bridge rollout.
