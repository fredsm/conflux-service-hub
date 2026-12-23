# Stage 13Y — Versioned migration foundation

Database schema **26** is unchanged. No new persistent service, network listener,
database table or application privilege is introduced. 13Y is a development
checkpoint; do not publish this transitional package for an installed v0.0.5
updater. Complete 13Z orchestration and 13AA updater transition first.

## 13Y.1 — migration inventory and invariants

The exact published SQL/Go steps now run through the shared private
`migrateSteps` engine. A production migration always targets the compiled
current schema; test-only callers can construct older schema fixtures. All
pending steps run within a single SQLite transaction; the ledger and
`PRAGMA user_version` advance together.

| Versions | Migration behavior |
|---|---|
| 1–3 | Tables, settings, Flux history backfill and resource records |
| 4–7 | Security tables, defaults on new columns, intentional replacement of experimental sessions/credentials, conservative disabled policies, Vault key registry; nonempty pre-registry Vault records require manual recovery |
| 8–11 | Connectivity, certificate registry and semantic compatibility fences |
| 12–19 | Pipelines, crypto grants, file/worker/software tables, CDN and network semantics; existing records preserved |
| 20–26 | Blueprint/Git/reconciliation/topology/agent/remote-work tables, topology seed/backfill, additive built-in permissions |

Do not edit released migration SQL to resolve a future data mismatch. Add a
new explicitly numbered migration for future changes. Old experimental
sessions/credentials are intentionally invalidated and must not be resurrected.
Unknown legacy Vault ciphertext must not be decrypted, discarded or re-keyed
implicitly. The migrator neither provisions nor rotates Vault keys.

## 13Y.2–13Y.4 — local migration utility and validation contract

The signed core package includes `conflux-migrator` at its archive root. It is
a one-shot command, not a daemon. Run it as the non-root owner of a private,
canonical, quiescent workspace containing a standalone `conflux.db` (mode 0600)
and, if registered, a copy of the matching `conflux.db.vault-keys` directory.
Reject symlinked paths, hardlinked DBs, live WAL/SHM/journal sidecars, incorrect
ownership, unsupported versions, mismatched expected source, and corrupt or
incomplete migration history. Workspace isolation and obtaining the consistent
backup remain the caller's responsibility; confirmation is not a proof that
all writers have stopped. Never point migrate at live production state.

```sh
conflux-migrator -action capabilities
conflux-migrator -action inspect -workspace /absolute/private/staged
conflux-migrator -action plan -workspace /absolute/private/staged
conflux-migrator -action migrate -workspace /absolute/private/staged -source-schema 11 -confirm-staged-copy
conflux-migrator -action validate -workspace /absolute/private/staged
```

Protocol 1 provides bounded JSON results: source/target schema, step sequence,
integrity, preservation and Vault registry/key verification status. Capabilities
declares source schemas 1–26 and initialization from 0. Errors are nonzero exit;
no successful report is emitted until the transaction commits. Inspect/plan
and validate are read-only and require any registered copied keys; migrate
requires an explicit matching source and confirmation. Initialize exclusively
creates a new DB with source 0. All invocations have a 15-minute execution
deadline; later orchestration must enforce an independent process limit too.

Validation includes SQLite integrity and foreign-key checks, contiguous
migration ledger, known current tables and current Flux/pipeline/Blueprint/
topology revision pointers, registered Vault key fingerprints and record
relationships. From source 11 onward all pre-existing user tables except the
migration ledger and the system permission catalog are compared by ordered
content digest; the existing permissions must be retained. Earlier sources
use stable projections for settings, Fluxes/revisions, identities, policies,
audit and registered Vault data while allowing the documented security
transitions. Results never report row values, key bytes or digests. This is not
a complete semantic validation of every historical application object or
cryptographic payload; end-to-end service health remains required in 13Z.

## 13Y.5 — fresh install and transitional Core behavior

The new installer requires the explicitly supplied verified migrator when
using a package containing it. It initializes/validates the default fresh DB
as the non-root Core service account and installs a service drop-in using
`-require-initialized-db`. It refuses to initialize an existing database or
silently select a custom DB path. Fresh installation, after independently
verifying and extracting the new-format package with its compatible updater:

```sh
sudo bash /root/conflux-verified/deployments/install.sh \
  /root/conflux-verified/conflux v0.0.6 \
  /root/conflux-verified/conflux-updater \
  /root/conflux-verified/conflux-migrator
```

Use the actual release identifier. The optional legacy installer mode is kept
for native historical fixtures or old locally built bundles without a migrator.
`-require-initialized-db` / `CONFLUX_REQUIRE_INITIALIZED_DATABASE=true` rejects
uninitialized/older/newer DBs and inconsistent history without migrating.
Normal Core, admin and Vault commands honor this explicit mode. Core startup
on historical units remains backward compatible until 13Z activates the new
upgrade protocol, because the existing updater still expects the candidate to
migrate during startup. This is deliberate: switching the default now would
break working historical upgrade paths. The old compiled migration preview is
not removed until 13Z. No installed v0.0.5 binaries/units are changed here.

Archive extraction recognizes the optional exact regular migrator member in
new updater builds. Legacy staging still extracts only Core; no migrator is
run during normal upgrade activation in this checkpoint. Old v0.0.5 archive
allowlists will reject the new member, so the eventual trusted updater
transition is mandatory before installing a new-format release.

## 13Y.6 — regression gates

Go tests cover populated schema 1–26 fixtures, historical Flux backfill,
preserved user/auth fields, strict opening, fresh initialization, invalid
ledger/future schemas, failed migration rollback, staged source mismatch,
sidecar/symlink rejection, registered Vault key validation and record digests.
Native matrix runs the candidate migrator as the service account against a
SQLite snapshot and matching copied keyring of each historical baseline while
the source remains unchanged. A new fresh native matrix cell runs the verified
installer/migrator, strict Core startup and the existing upgrade/rollback
checks. Both existing CI workflows must pass before 13Z; LXC acceptance and
signed release publication remain separate gates.

13Z owns staging and executing the utility in a dedicated sandbox, stopped
backup, activation journal and crash/recovery semantics. 13AA owns independent
updater versioning, supervisor and secure updater replacement.
