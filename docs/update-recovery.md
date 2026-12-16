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
supported. A failed activation before startup may require the recovery command.
Previously staged versions cannot currently be reused by the activation command.
Actual systemd/LXC integration testing remains required.
