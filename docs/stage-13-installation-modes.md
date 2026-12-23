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

No new archive members or schema changes. Normal signed UI updates remain available. Native CI exercises bad raw signature/hash, missing confirmation, pre-start migration failure recovery, retain-data reinstall and reset on an existing installation. Power-loss and real LXC acceptance remain 13AB.5.

## 13AB.4: independent local component upgrades

Use the independently verified new installer and a root-private full signed bundle:

```sh
bash /root/verified/deployments/install.sh --bundle /root/conflux-release --mode upgrade --component core
bash /root/verified/deployments/install.sh --bundle /root/conflux-release --mode upgrade --component updater
bash /root/verified/deployments/install.sh --bundle /root/conflux-release --mode upgrade --component supervisor
bash /root/verified/deployments/install.sh --bundle /root/conflux-release --mode upgrade --component all
```

The new signed manifest includes a supervisor version and replacement protocol. The supervisor reports them through `-build-info`; it is still inside the Core archive, with no additional release download. The package builder can override `CONFLUX_SUPERVISOR_VERSION` independently (default: the updater version). The installer verifies all candidate identities and uses only the signed candidate updater for offline preparation, installed-updater status, and delegated Core activation. Previously installed maintenance executables are never invoked as installation or diagnostic commands, although systemd naturally runs the selected supervisor guard and updater when restarting the control service.

- **Core:** requires a newer Core version; stages Core and matching migrator and delegates to the established updater transaction. The installed updater and supervisor binaries remain unchanged; restore the prior control service activity.
- **Updater / supervisor:** stop only the updater control and one-shot replacement services, persist a private backup and atomically replace the selected binary. Verify control-service readiness and the unchanged Core PID. Do not open SQLite or restart Core. Successful repair starts control even if previously broken/stopped; enablement is unchanged.
- **All:** replace both maintenance binaries and verify control first, then delegate the Core migration and activation; restore control after the committed Core upgrade. This is ordered, not a single filesystem-atomic change. If Core safely rolls back, restore the old maintenance files. If Core commits but control readiness fails, keep the committed Core/DB and both component backups for recovery.

Known component versions are checked against downgrade (same-version component repair is allowed). If no trusted local recorded version, terminal replacement history or authenticated running broker version is available, use `--confirm-repair` explicitly or accept the interactive prompt; the candidate is signed but its version cannot be compared to an unknown incumbent. On a pre-13AB installed supervisor this confirmation is usually needed. Never invoke a damaged incumbent just to identify it. Configuration, updater preferences/history, Vault keys, and pinned signing key remain preserved; these upgrades currently require unchanged standard managed unit files and refuse custom/different unit definitions. Unit-contract changes require a separately planned verified reinstall/bridge.

The component transaction journal and originals are retained under `/var/lib/conflux-install/install-<id>/backup/`; control-only guards block automatic replacement while pending. The installer and updater share their lifecycle and update locks; during Core activation the candidate acquires the normal update lock under the exact pending local journal authorization. Normal CLI/UI updater mutations remain fenced. Interrupted operations can be inspected and recovered with the trusted installer `--recover-install`. Recovery verifies the saved candidate against the pinned signature, restores maintenance binaries only where Core has not committed, and delegates unresolved Core recovery to the existing updater migration/recovery logic. It never overrides the safety guard against losing writes after schema promotion.

Native CI covers broken updater and supervisor repair, failed signed supervisor rollback, unchanged Core PID, selected Core and all-component upgrades, pinned signing key and preserved SQLite/Vault/admin state. Final target-LXC and interrupted-system acceptance remain 13AB.5.


## 13AB.5: release and interruption acceptance

The native test runner now exercises the real signed lifecycle manager with an unrelated signing key, an incompatible signed supervisor protocol, an interrupted supervisor replacement, an interrupted outer installation with a committed Core transaction, and partial pre-start archival. It also verifies that recovery refuses to overwrite state once a Fresh/Reinstall candidate may have written. These are deterministic durable-journal fixtures on a disposable systemd host, not physical power-cut experiments. Core PID, exact maintenance binaries, version-file permissions, SQLite integrity and retained rows, administrator sign-in, Vault key bytes and pinned release trust key are checked at the appropriate points. The existing cross-schema native baseline matrix and package fixtures remain in CI.

### Release gate

- Require both Go Foundation CI and Native Deployment CI to pass on the exact `dev` commit to be released.
- Dispatch the existing signed-release workflow from that commit with an unused numeric tag, stable channel, and optionally distinct updater and supervisor versions. Both default to the release tag unless overridden (supervisor defaults to the updater version). Do not reuse a component version for changed binaries. The release workflow still runs dependency checks and signs the manifest; no new assets are introduced.
- On an existing schema-26 v0.0.6 host, test an independently verified full bundle using the procedure below. The supervisor may have no trusted installed version record, so review its signed identity and explicitly authorize `--confirm-repair` if requested. Core-only UI upgrade and local maintenance-component upgrades are separate operations.
- Do not publish a release or claim target-LXC acceptance merely because the CI fixtures are present.

### Target Debian 13 LXC checklist

Take a Proxmox snapshot/clone and separately retain a protected database/configuration and Vault-key backup before lifecycle testing. Perform reset, broken-component and interruption drills only on a disposable clone; do not manufacture pending journals or remove guard files on a real installation.

1. From the signed stable release, download `manifest.json`, `manifest.sig`, the matching Linux Core archive and the architecture-specific standalone updater named in the manifest. Keep the bundle in a root-owned 0700 directory. Use the existing independently trusted Ed25519 public key, never a key downloaded alongside the release.
2. Verify the detached signature and compare the raw updater size and SHA-256 against its entry in the signed manifest before making that binary executable. Use the authenticated raw updater with `-key /etc/conflux/release-public.pem -offline /root/conflux-release -prepare-install /root/conflux-verified` to verify and extract the Core package into a new directory. Do not run the unpacked installer before verification.
3. On the v0.0.6 clone, use the verified installer and the full signed bundle with `--mode upgrade --component all` (or the separate component modes followed by Core). Confirm the existing administrator can sign in, data and Vault entries are readable, pinned key remains unchanged, and the Core/migrator report schema 26.
4. Check the Core and updater control service status, independent updater and supervisor build info, updater health and exact active release. The one-shot replacement supervisor service is normally inactive. For updater-only and supervisor-only tests, record the Core PID before and after; it must not change.
5. On clones, test Reinstall with database/configuration retained; database reset with configuration retained (new administrator required); and Fresh with explicit confirmation. Confirm old SQLite, configuration and Vault keys remain accessible only in the protected archives. For empty databases, generate a local setup token, complete browser setup through configured HTTPS, and verify it cannot be reused.
6. Reboot the clone after a successful change and recheck the services and sign-in. Review journal states and retained archives. If an actual interruption occurs, follow the recovery procedure below instead of manually copying SQLite.

Useful non-destructive service checks as root:
```sh
systemctl is-active conflux conflux-updater-control
systemctl status conflux-updater-replace --no-pager
readlink /opt/conflux/current
systemctl show -p MainPID conflux
/opt/conflux/current/conflux -build-info
/opt/conflux/updater/conflux-updater -build-info
/opt/conflux/updater/conflux-updater-supervisor -build-info
/opt/conflux/updater/conflux-updater -updater-health
journalctl -u conflux -u conflux-updater-control -u conflux-updater-replace -n 100 --no-pager
```

### Recovery rules

If an install is pending, retain its journal under `/var/lib/conflux-install/` and any updater transaction under `/var/lib/conflux-updater/`. Do not remove pending markers, service guard files or backups to force startup. Use the trusted verified install script with `--recover-install`. A pre-start archive can be restored; an interrupted maintenance replacement can roll back only when Core did not commit; a committed Core must retain its database and new release. If Fresh/Reinstall reached the first candidate start or the updater cannot establish a safe Core state, stop and preserve both old and candidate copies for operator inspection. Never copy a live SQLite database or assume returning the release symlink also rolls back the database.

Schema 26 and signed package members remain unchanged. Actual LXC execution and physical interruption testing are operator acceptance items.
