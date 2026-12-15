# Independent updater (2H–2J)

Build cmd/conflux-updater and install it as a root-owned executable under
/opt/conflux/updater. Release packages also include the updater executable.
Provision the trusted Ed25519 public key independently at
/etc/conflux/release-public.pem. For private repositories provide a read-only
GitHub token via CONFLUX_GITHUB_TOKEN in a protected root environment.

Run conflux-updater to discover and verify the latest stable release.
Run conflux-updater -stage to download and stage its application binary.
The current symlink and running service are unchanged. Activation is deliberately
not exposed until database backup, service shutdown and recovery are implemented.
The internal atomic symlink primitive is tested separately.

Only schema 3 and release format 1 are accepted for now. Downloads are bounded
but currently buffered in memory. No automatic updater replacement, downgrade
policy, offline package CLI or persistent transaction journal is implemented yet.
The root installation directories and trusted key must not be writable by the
application account.
