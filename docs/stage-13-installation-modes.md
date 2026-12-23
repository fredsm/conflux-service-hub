# Stage 13AB — native installation, repair and administrator setup

Schema remains **26**. The installed baseline is signed v0.0.6. This is an incremental implementation; existing UI updates and the existing verified updater bridge remain supported until all acceptance gates pass.

## Agreed installation modes

| Mode | Database / identities / Vault keys | Configuration | Executables |
| --- | --- | --- | --- |
| Fresh | Archive existing state, initialize a new database; create new administrator | Archive existing settings, install defaults | Core, migrator, updater, supervisor |
| Reinstall | Choose preserve all database state and associated keys, or archive and reset all (new administrator) | Independently choose preserve or reset deployment configuration; reject incompatible database/key paths | All four |
| Upgrade | Preserve all data, users, keys and configuration | Preserve existing settings; apply only verified compatible managed deployment changes | Choose Core + migrator, updater, supervisor, or all |

Never silently replace the pinned release trust key. A new host must provision its trusted signing public key from a trusted source before validating a signed release. Existing installations must retain that key across all modes. External managed storage or proxy configuration is not recursively deleted. Backups contain sensitive data and must remain root-private. User-only restoration is explicitly excluded.

## Checkpoints

1. **13AB.1 — administrator setup:** local token issuance and rotation, hashed token with 30-minute expiry in existing platform_settings, HTTPS same-origin endpoint, bounded attempts, atomic first-admin creation and token consumption, browser setup form, tests. Existing CLI provisioning/recovery remains supported.
2. **13AB.2 — installer contract and preflight:** explicit mode and selection, detect full/partial installations, validate signed package and trusted host paths, shared update locks and journal checks, refuse unsupported/custom deployment layouts before changing anything. Maintain positional local-build installation compatibility for native CI.
3. **13AB.3 — Fresh and Reinstall:** stop services in controlled order; archive all affected owned directories, deployed units, configuration, database including sidecars and keys; initialize via verified migrator or validate/migrate a staged preserved copy; stage executables and deployment files; atomic activation, service readiness and rollback/recovery. Provide explicit reset confirmation; never discard archived state. Restore the old service state on failure. Issue a new setup token only for a new empty database, display on trusted local console, never in service logs.
4. **13AB.4 — selected local upgrades:** reuse the established candidate migration/activation orchestration for Core and migrator. An independently verified local installer must be able to replace a damaged updater or supervisor without invoking incumbent executables. Support supervisor build identity/protocol compatibility, staged verified replacements, persistent recovery journal and restart/health verification; updater/supervisor-only operations must not stop Core or touch SQLite.
5. **13AB.5 — acceptance:** signed package fixtures, wrong signature and incompatible protocol rejection, interruption recovery, preserved credentials/Vault/SQLite checks, fresh and reinstall reset confirmation, old-to-new upgrade, component-only repair with Core still online, native systemd and LXC testing. Both Go Foundation CI and Native Deployment CI must pass before a new signed release.

## Administrator setup checkpoint usage

After a new database is initialized, run as the owner of its private directory (root authorizes the service-account invocation):
```sh
runuser -u conflux -- /opt/conflux/current/conflux -require-initialized-db \
  -database /var/lib/conflux/conflux.db -setup-token
```
The token is displayed once; generating another invalidates the old one. Open the configured HTTPS management console, select First-time administrator setup, enter token, username and password, then sign in. No token in URLs. No setup is allowed after any user exists. An operator may continue to use the local `-bootstrap-admin` or `-recover-admin` commands. If the token expires, locally generate a replacement. Issuance never creates or migrates a database. Restoring an old empty database may restore its unexpired token digest; rotate locally before exposing that restored instance.

## 13AB.2–3: signed native lifecycle manager

The legacy positional invocation remains initial-install-only. For the new lifecycle modes, provision the pinned Ed25519 key under `/etc/conflux/release-public.pem` from a trusted source, obtain the signed stable release bundle (manifest, signature, architecture-specific tar and raw updater), and independently verify the release before executing the packaged installer. Use a root-owned mode 0700 bundle directory containing root-owned, non-writable-by-others files.

From the independently verified package:

```sh
bash /root/verified/deployments/install.sh --bundle /root/conflux-release
bash /root/verified/deployments/install.sh --bundle /root/conflux-release --mode fresh --confirm-reset
bash /root/verified/deployments/install.sh --bundle /root/conflux-release --mode reinstall --database keep --configuration keep --confirm-reset
```

For reinstall, select `keep` or `reset` independently for database and configuration. Existing installations require explicit confirmation even when preserving both. Only stable versions, the standard native filesystem layout, default database and probe paths, and known managed units/drop-ins are supported. A custom mount, environment syntax, service override, unresolved updater transaction, missing required signed members, incompatible database, or downgrade is rejected. Fresh reset replaces configuration with the default local-management settings; configure HTTPS/trusted proxy before using browser setup. The pinned release key is always copied unchanged.

The installer verifies the raw updater and whole package against the pinned key before executing candidate code, checks build and migration identity, obtains both installer and updater locks, and records the transaction in `/var/lib/conflux-install/install-<id>/`. Existing directories and units are renamed on their own filesystems into root-private `/opt/.conflux-install-archives/<id>/`, `/var/lib/.conflux-install-archives/<id>/`, and `/etc/.conflux-install-archives/<id>/`. All previous releases, SQLite sidecars and Vault keys, updater state and deployment settings are archived; no old installation is deleted. Kept data/configuration are copied, then the candidate migrator validates or migrates the stopped copy against the signed schema range. Updater history is archived rather than replayed; when retaining configuration, the release channel is retained but automatic updates are deliberately disabled pending administrator review. External service data and proxy settings outside the managed paths are not modified. The Linux service accounts are reused, not deleted.

Systemd guard drop-ins block normal starts across preparation and archival. Before the first candidate start, failure automatically attempts rollback with the previous originally active services restored. Following an interruption, use the trusted install script with `--recover-install` **only** for pre-start recovery. The journal is durable; after the point where the candidate might write, recovery refuses automatic database rollback, fences the services and leaves candidate and archive for manual review. An interrupted install blocks new native updater mutations until resolved. A successful fresh/reinstall starts and enables both services and verifies Core's exact executable/version/schema and the updater's readiness. A new DB receives a setup token on an interactive terminal; unattended operations print the local issuance command instead of logging a token.

No new archive members or schema changes. Component-only Upgrade is intentionally not yet implemented (13AB.4); normal signed UI updates remain available. Native CI exercises bad raw signature/hash, missing confirmation, pre-start migration failure recovery, retain-data reinstall and reset on an existing installation. Power-loss and real LXC acceptance remain 13AB.5.
