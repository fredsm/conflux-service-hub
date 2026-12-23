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

This checkpoint does **not** yet implement installer archive/reinstall/component-upgrade modes. Do not try them using the legacy installer.
