# Update and recovery
Use a trusted root-installed updater with a separately provisioned signing key.
Initial installation must use a stable vMAJOR.MINOR.PATCH release identifier
matching the binary build version. The updater rejects downgrades and prereleases.
Run conflux-updater -activate to download, verify, stage and activate a new release.
Use -health-address for a custom dedicated loopback probe port (default 8444); use -legacy-health-address for a schema-3 source on a custom management port (default 8443).
Run conflux-updater -recover after an interrupted transaction; recovery stops the
service, validates the database, switches to the previous binary and verifies it.
Completed journals are archived on the next activation or recovery.
Recovery is explicit, not automatically invoked on boot. Database snapshots are
never automatically restored, to preserve writes. A cross-schema upgrade to the current schema
first backs up the stopped database and runs migration against a disposable
copy. If the new release fails after changing the live schema, rollback stops
and leaves the transaction pending; neither the old binary nor an older
database snapshot is activated automatically. Preserve both the live database
and the verified pre-migration backup; an administrator must inspect the
journal and decide whether to repair forward or explicitly restore a backup
with informed acceptance of any data loss. Do not simply restart an
incompatible older release. Failures after durable transaction intent attempt rollback immediately; the explicit
recovery command remains necessary if rollback fails or the updater is interrupted.
Previously staged versions can be reused after fresh verification and byte comparison.
The history command shows the current release, active or most recent transaction,
and up to 100 archived records.
Actual systemd/LXC integration testing remains required.

The stopped-service backup copies the database and any remaining WAL into a
private workspace, then creates and checks a SQLite snapshot there. This avoids
creating root-owned SQLite sidecar files in the service-owned database directory.
