# Stage 10V–10X — Software Management console and native deployment

Schema **17** remains unchanged. External software management is not CONFLUX
self-update, a Flux, or an execution worker. Neither acquisition nor deployment
planning is enabled by default; no installer or lifecycle timer is enabled by
a Core upgrade or fresh installation.

## 10V — Typed management console

The Software management workspace is distinct from Update Manager. It includes:
- Registries and software definitions: immutable revision lookup, typed provider,
  channel, trust, pinned Vault identifiers/versions, explicit credential grants.
  Granting credential use is a separate security administrator action.
- Releases: explicit discovery, immutable observations, single-asset manual
  metadata registration, exact definition revision and platform, optional raw
  publisher manifest/signature files. Multi-asset provider observations are
  displayed; use the existing API for manual multi-asset registration.
- Acquisitions: status, exact byte progress, cancel and manual resume using the
  original file, sequential binary chunks of at most 1 MiB; the server checks
  offset and artifact evidence. Refresh for new background results.
- Artifact repository: verified acquisition to private publication, publication
  enable/disable/retirement, retention policy and explicit digest pruning and
  detach. No public artifact URL, generic CDN exposure or implicit download access.
- Deployment: host targets, immutable plans and exact publication revisions,
  downloadable offline install plan or lifecycle request, approved activation
  and rollback requests, cancel request and signed receipt import.
- Diagnostics: repository status and aggregate states, last reported signed
  observation, stale agent contact and admission/cancellation status.

Reads use the existing human software-read permission. Administrator mutations
and security administrator trust grants use existing CSRF and recent
authentication checks. The UI cannot supply host usernames, paths, unit names,
root commands, agent bearer tokens or receipt private keys. The server is
authoritative; UI availability hints do not confer permission. No new public
listener, machine credential scope or Vault grant is implied. Offline exports
cannot be remotely revoked. Refresh displays the last confirmed receipt, not
continuous application health.

## 10W — Optional signed native companion

The release workflow builds two additional companion archives:
`conflux-software-tools-<version>-linux-{amd64,arm64}.tar.gz`.
The existing format-1 signed manifest includes a separate `software_tools`
array of size and SHA-256 pins. Core archive members and `assets` remain
unchanged so existing schema-17 updaters can still verify and stage Core.
The existing release signature authenticates the companion digests; no new
signing key is needed. The Core updater intentionally ignores that optional
manifest field and never downloads or installs these tools.

On Debian 13, obtain the release manifest, signature and matching companion
from the signed release. Use the provisioning verifier from a trusted checkout
of this repository and the independently provisioned release **public** key
(not a key downloaded along with an untrusted bundle). Install Python 3 and
OpenSSL if absent. Run as a host administrator:

    python3 deployments/install-software-tools.py --bundle /path/to/release-files --public-key /path/to/trusted-release-public.pem --verify-only
    sudo python3 deployments/install-software-tools.py --bundle /path/to/release-files --public-key /path/to/trusted-release-public.pem

The verifier snapshots signed manifest bytes, enforces exact architecture,
archive digest, bounded entries, an exact regular-file whitelist and ELF
architecture. It does not extract or execute arbitrary archive paths. Explicit
root provisioning places immutable versioned tools and templates in
`/opt/conflux-software-tools/releases/<version>` and atomically changes its
root-controlled `current` link. It does not alter Core, the updater, database,
unit directory, target config, identities, or app state. Re-running the exact
bundle is idempotent. Root must stop any enabled software-agent timers and
wait for in-flight lifecycle units before switching the helper version; reboot
or Core update does not automatically update companions. Root may retain
previous verified tool releases; do not switch a tool while a journal is pending.

Provision each target using [10M–10O](stage-10-deployment.md) and
[10P–10R](stage-10-lifecycle.md). Use separate non-login installer and app UIDs,
root-protected trust and receipt keys, protected inactive and active roots,
and a fixed root-managed app unit. Enable acquisition and deployment in the
Core environment only after independent provisioning, then restart Core.
No changes to the separate Nginx reverse proxy are needed if the existing HTTPS
management origin permits the exact scoped software API routes. Do not publish
the updater socket, agent credentials or artifact repository as generic storage.

For optional 10S online polling, follow [agent provisioning](stage-10-automation.md).
Test the one-shot helper as root first. Then, **only when desired**:

    sudo install -m 0644 /opt/conflux-software-tools/current/conflux-software-agent@.service /etc/systemd/system/
    sudo install -m 0644 /opt/conflux-software-tools/current/conflux-software-agent@.timer /etc/systemd/system/
    sudo systemctl daemon-reload
    sudo systemctl enable --now conflux-software-agent@app-one.timer

Replace app-one with the exact provisioned target ID. The template runs a
bounded root one-shot for that target, not a shell or generic remote command.
No automatic release discovery, stage/download or release selection is implied.
Stop and disable the timer to suspend polling; do not kill an in-flight
operation unnecessarily. Recovery remains independent of expired tokens.

## 10X — acceptance

Foundation CI checks typed request construction, upload offset/chunk limits,
mock browser navigation and read-role controls, existing Go unit/race tests,
two Linux architectures, signed companion manifest/archive validation, wrong
key and altered archive refusal, invariant legacy Core archive contents, inert
root provisioning and unprovisioned helper refusal. Native CI continues the
existing signed Core upgrade and downgrade/migration safeguards unchanged.
Both workflow results must be green before marking software implementation
complete. A real target LXC is a separate operational acceptance gate:

1. Upgrade existing schema-16/17 deployment with the independent supported
   updater, confirm existing services/worker placement/management readiness,
   schema 17 and no external helper activation. Preserve the Vault key backup.
2. Confirm repository/planning disabled by default and unauthenticated, viewer,
   stale-session and CSRF mutations denied. Enable acquisition explicitly.
3. Create manual and network registries; check registry revision and Vault grant
   revocation. Verify retain-only cannot publish, digest mismatch quarantines,
   signed evidence verifies, interrupted manual transfer resumes.
4. Authorize a machine for one private publication only; test range/revocation,
   cross-publication denial and reference-blocked retention.
5. Provision two independent targets. Check wrong UID, wrong architecture and
   wrong trust rejection; stage a raw ELF under its installer UID and verify no
   active process change. Provision fixed app unit and receipt key.
6. Approve activation using console; export operation or poll with exact target
   identity, confirm health and signed receipt; activate a second revision,
   force an unhealthy candidate and verify rollback to an independently trusted
   predecessor. Test manual rollback and wrong/replayed receipt rejection.
7. Test revoked online credential/publication, cancellation, mid-operation
   interruption, recovery and idempotent receipt redelivery. Confirm diagnostics
   distinguish last signed observation from live health.
8. Enable the timer only on the intended target after manual success; ensure
   root tools and app service cannot use Core DB, Vault, or updater socket via
   the unprivileged app/installer identities. Confirm Core update does not
   replace companion tools or alter application active state.

Raw Linux ELF only; package managers, archives, arbitrary command adapters,
remote non-local agents, automatic release rollout, generic OS sandboxing and
continuous external-app monitoring remain out of scope. Actual Debian 13
Proxmox LXC validation is required before enabling production lifecycle timers.
