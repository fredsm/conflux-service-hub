# Update and recovery
Use a trusted root-installed updater with a separately provisioned signing key.
Initial installation must use a stable vMAJOR.MINOR.PATCH release identifier
matching the binary build version. The updater rejects downgrades and prereleases.
Run conflux-updater -activate to download, verify, stage and activate a new release.
Use -health-address for a custom loopback management port.
Run conflux-updater -recover after an interrupted transaction; recovery stops the
service, validates the database, switches to the previous binary and verifies it.
Completed journals are archived on the next activation or recovery.
Recovery is explicit, not automatically invoked on boot. Database snapshots are
never automatically restored, to preserve writes. Schema changes are not yet
supported. Failures after durable transaction intent attempt rollback immediately; the explicit
recovery command remains necessary if rollback fails or the updater is interrupted.
Previously staged versions can be reused after fresh verification and byte comparison.
The history command shows the current release, active or most recent transaction,
and up to 100 archived records.
Actual systemd/LXC integration testing remains required.

The stopped-service backup copies the database and any remaining WAL into a
private workspace, then creates and checks a SQLite snapshot there. This avoids
creating root-owned SQLite sidecar files in the service-owned database directory.
