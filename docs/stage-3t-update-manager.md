# Stage 3T — independent Update Manager control

The non-root management console exposes Administration / Update Manager to administrators only. All mutations require HTTPS, an authenticated human with SystemWrite, CSRF and recent authentication. The database records authorization of a request, while the independent root updater records job progress and transaction outcomes. The management account has no sudo access. No arbitrary commands, paths, URLs or package upload are accepted. A dedicated root-owned systemd service listens on a group-restricted Unix socket, validates Linux peer credentials, and accepts a bounded set of actions. Its trust boundary includes the Conflux service account: compromise of that account could request a signed upgrade or change preferences, but cannot select an arbitrary binary or command. Host administrators control the signing key, repository and service configuration.

## One-time setup for an existing Stage 3S deployment

The existing Stage 3S application (schema 7) must first be upgraded manually, preserving state. Use the separately built **Stage 4-compatible updater executable from the matching dev Stage 3T integration** (supports schemas 3–11), not the schema-7 updater built from stage3-deployment. The application installed now must come from stage3-deployment, not dev. The updater is not automatically replaced by a release. Upgrade it independently before a future release needs a newer schema than it supports.

After CI succeeds, back up /var/lib/conflux (SQLite plus matching Vault keys) and /etc/conflux while the service is stopped and hold the existing /opt/conflux/.update.lock while replacing the application and independent updater with matching trusted builds. Keep the old versioned release. Use a monotonically increasing stable-form local version (for example v0.0.3 if v0.0.2 is installed). See Stage 3S local maintenance instructions. Install the root-owned service unit from deployments/systemd/conflux-updater-control.service:

    install -o root -g root -m 0644 deployments/systemd/conflux-updater-control.service /etc/systemd/system/conflux-updater-control.service
    systemctl daemon-reload
    systemctl enable --now conflux-updater-control
    systemctl status conflux-updater-control --no-pager

The existing stage3-deployment branch can be updated independently from dev; no schema migration occurs until the selected Stage 4 release is activated. The service has no new LAN port. The old management environment and NPM configuration remain intact.

## Provision signing trust and publish releases

Generate an Ed25519 signing key on a trusted operator machine, keep its private part protected/offline except when provisioning the GitHub Actions repository secret RELEASE_SIGNING_KEY. Install the public key independently on the LXC at /etc/conflux/release-public.pem, root-owned and not group/world writable; never download trust from an unverified release.

    umask 077
    openssl genpkey -algorithm ED25519 -out release-private.pem
    openssl pkey -in release-private.pem -pubout -out release-public.pem

Do not put either secret/private key in the Git repository. Set the secret in GitHub repository Settings > Secrets and variables > Actions (value is the entire private PEM). Copy only the public PEM to Conflux and install with root:root mode 0644; verify its fingerprint through a trusted channel. If the repo is private, put the read-only CONFLUX_GITHUB_TOKEN in /etc/conflux/updater.env (root:root, 0600), then restart the independent service. This file is not read by Conflux. The default repository is fredsm/conflux-service-hub.

The signed-release workflow supports manually selecting the ref and a unique numeric version tag with stable or development channel. Stable tag pushes also publish stable releases. Development releases are GitHub prereleases but use unique increasing numeric version tags; do not reuse/promote an existing tag or overwrite assets. The channel is recorded in the signed manifest; legacy manifests lacking it are stable. The package hash/size, architecture and target schema are verified before staging. Release notes are unsigned GitHub metadata rendered as plain text, not a trust decision. Never publish a release containing untested commits or private data.

For the first Stage 4 upgrade, publish a signed release from the green dev commit with a new numeric version greater than the installed Stage 3T version, e.g. v0.0.4. Select the matching channel in the console; check, optionally stage, confirm install. The compatible independent updater previews the schema 7 → 11 migration on a disposable copy, makes a consistent SQLite backup, switches the versioned symlink and checks real process identity, version and readiness. Vault keys persist outside the release; keep coordinated offline backups of SQLite and all Vault keys.

## Scheduling and recovery

Default is disabled. Administrators can select check or install every 24 hours; automatic install is restricted to stable same-schema releases. Development can be checked automatically but installed manually. A root-owned state record persists preferences, candidate identity/digest, staged version and job status. Install always re-verifies the exact selected signed manifest and package. UI polls status; the independent service stays alive while Conflux restarts. An interrupted updater operation disables automatic scheduling on broker restart. Pending transactions prevent new work. Same-schema failures roll back under the guarded transaction; a failed cross-schema migration may leave Conflux stopped, in which case the UI cannot serve and local operator recovery is required. Never restore an older database automatically over newer writes. See docs/update-recovery.md.

## Deployment acceptance

CI exercises the control protocol, role/CSRF boundary, root service socket, preferences persistence and existing signed offline update/recovery. Real GitHub publication requires a provisioned signing secret; live Proxmox/NPM upgrade is a separate acceptance test.
