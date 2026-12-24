# Native installation

## Signed stable release installer

On Debian with systemd, including Proxmox LXC, use the repository's
[release installer wrapper](../deployments/conflux-install-release.sh) to
download and authenticate a stable release and launch the native installation
manager. The wrapper requires Bash, curl, OpenSSL and Python 3.11 or newer,
plus an independently provisioned trusted Ed25519 public key at
`/etc/conflux/release-public.pem`. Never download a replacement key alongside
an untrusted release.

On the target host, download the wrapper from the development branch, review
it (or use a pinned, reviewed commit rather than a moving branch), and run
as root:

```bash
curl -fL --proto '=https' --proto-redir '=https' \
  -o /root/conflux-install-release.sh \
  https://raw.githubusercontent.com/fredsm/conflux-service-hub/dev/deployments/conflux-install-release.sh
less /root/conflux-install-release.sh
bash /root/conflux-install-release.sh v0.1.0
```

Replace the example version with an existing signed stable release tag.
The wrapper selects AMD64 or ARM64 and the signed independent updater version,
validates the manifest signature and both asset hashes and sizes, and extracts
a verified package into a unique root-private directory under /root. Do not
execute downloaded release assets before verification. The packaged installer
independently re-verifies the bundle, presents Fresh/Reinstall/Upgrade and
component selection, and performs the actual installation. No mode is selected
automatically. The download and verified directories are retained for reuse.
See [installation modes and recovery](stage-13-installation-modes.md) for
data retention, administrator provisioning and recovery behavior.

## Historical native bootstrap (Stage 2A–2D)

Target: Debian Linux with systemd, including Proxmox LXC. No Docker required.
This initial installer accepts a trusted local executable, not a remote URL.
Signed release verification and upgrades are subsequent Stage 2 work.

From a checked-out repository, build with make build, then run:

    sudo bash deployments/install.sh bin/conflux 0.0.1-dev bin/conflux-updater
    sudo systemctl enable --now conflux
    curl --fail http://127.0.0.1:8443/healthz
    journalctl -u conflux

The installer deliberately does not start the service or replace an existing
installation. A partial installation requires administrator inspection before retry.

## Layout

- /opt/conflux/releases/<release>/conflux: root-owned immutable release.
- /opt/conflux/current: active release symlink.
- /opt/conflux/updater: reserved independent updater.
- /etc/conflux/common.env: root-controlled shared SQLite and readiness configuration (Stage 5A).
- /etc/conflux/conflux.env: core-specific root-controlled systemd bootstrap settings.
- /etc/conflux/updater.env: optional updater-only configuration (keep credentials root-only).
- /var/lib/conflux/conflux.db: persistent SQLite database, unchanged from Stage 1.
- /var/lib/conflux/cache and data: application-owned persistent directories.
- /var/lib/conflux-updater: root-only future update staging and backups.
- /run/conflux: ephemeral runtime state managed by systemd.
- Logs: systemd journal.

The application runs as the non-root conflux account. Management remains
loopback-only; HTTPS is required for authenticated human management (3D–3F). The dedicated updater probe is loopback port 8444.
See [Stage 3 management](stage-3-management.md) for local administrator setup. Do not expose
it through a public proxy. LXC sandbox compatibility must be tested on a real
container; do not disable isolation automatically if startup fails.

For self-updates use a stable signed release ID matching the binary version.
See updater.md for verified offline installation. Native integration is exercised
by the CI - Native deployment workflow on a disposable Ubuntu runner; validation
on a real Debian/Proxmox LXC remains a separate deployment gate.

For sign-in, configure a trusted management TLS certificate and key and provision the administrator as documented in [human security](stage-3-human-security.md).

For the first Stage 3 authenticated UI deployment, follow the [native Stage 3 runbook](stage-3-console.md#3r--native-first-deployment-on-debianproxmox-lxc). The daemon accepts CONFLUX_TLS_CERT and CONFLUX_TLS_KEY from the systemd environment file; flags can override them. The React console is included in the executable.

See [Stage 5A](stage-5-foundation.md#5a--shared-startup-configuration) for shared environment defaults and existing-installation migration.
