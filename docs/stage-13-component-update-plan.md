# Stage 13AC — signed component update planning and combined orchestration

Schema remains 26. The existing UI and scheduled Core-only behavior remain unchanged in 13AC.1–2. The UI design, end-to-end interruption fixtures and release acceptance follow in 13AC.3–5.

## 13AC.1: discovery and approval

The existing authenticated, SystemWrite- and CSRF-protected management endpoint accepts two additional actions for the stable channel: `check-plan` (no version) and `install-plan` (exact release version and `plan_id` returned by discovery). Both are audited through the existing SQLite authorization mechanism; there are no schema changes. The broker verifies the pinned Ed25519 key, stable release tag, architecture-specific Core and updater catalogs and exact manifest digest. It compares the actual Core release link and readiness schema, its running updater build version and optional protected supervisor version record. Missing supervisor identity is reported as manual maintenance, not inferred from Core or updater. A signed newer supervisor is advisory only. The planner never writes or executes the supervisor.

The recommendation selects newer components independently, including updater-only catalogs when Core is already current or older. No equal-version replacement or downgrade is scheduled. Core compatibility checks use the signed source/target schema range; a newer protocol can be deferred only when a newer independently verified updater is available. The replacement updater must still understand and verify the exact manifest before staging Core. Unknown/incompatible Core without a newer updater is blocked. Existing separate Core and updater actions remain available. Development channel remains Core-only.

The plan ID hashes the selected versions, observed source schema and signed manifest digest. It is an identity check, not a capability or authentication credential. The administrator approves the exact plan once; the broker rechecks the catalog and source observations before mutation. A changed plan requires rechecking.

## 13AC.2: orchestration and handoff

The root-private existing `control.json` persists the selected plan, combined phase, timestamps, and exact replacement journal identity. A new operation requires no competing installer, supervisor or unresolved Core transaction. Normal broker and root CLI mutations are refused while the combined plan is pending; read-only readiness and status remain available. The native installer already refuses unfinished control jobs. Scheduled jobs cannot request a component plan installation.

If the updater needs upgrading, persist the approved plan, download and verify its standalone signed asset, queue the established supervisor, durably persist the exact handoff, then dispatch. No supervisor code or privileges change. The replacement broker starts its status socket before waiting for the supervisor's terminal commit; it continues only after the replacement journal matches previous version, target version, payload digest and start identity, the running updater has the target version, and the shared update lock is available. The bounded handoff deadline survives a restart. If the previous updater is restored, the replacement is ambiguous or the handoff expires, Core is not installed. A legacy rollback broker may report the job as interrupted rather than expose the new combined status.

The new broker refetches the originally approved stable tag and revalidates exact digest, source release/schema and updater identity. It delegates Core staging and activation to the existing verified package, migrator, transaction and recovery path. An already committed Core is retained; interrupted preparation or Core activation is never blindly replayed. Recovery retains the established journal rules and does not attempt a database downgrade. A healthy newer updater remains installed if Core fails. Automatic Core installation is disabled on updater handoff; no unattended combined replacement is introduced. Supervisor replacement remains local only.

13AC.3 will expose the recommendation and advanced selections in the UI. Existing v0.0.7 deployments must first upgrade to a compatible updater using the existing separate operation/local installer; the old broker does not implement the new actions. The combined operation is not a single filesystem-atomic deployment: it is an ordered, independently recoverable transaction. No signed release is created by this checkpoint.

## Verification

Unit fixtures exercise signed independent version selection, schema compatibility, unknown protocol deferral, tampered catalog rejection, exact committed handoff matching, old/rolled-back updater rejection, restart reconciliation and mutation fences. Both Go Foundation and Native Deployment CI must pass before 13AC.3. End-to-end real handoff and interrupted Core failure fixtures remain 13AC.4–5.


## 13AC.3: Update Manager

The running updater advertises component plan protocol 1 even before a check. Core does not infer updater capability from release versions. On a compatible stable broker, **Check for updates** runs `check-plan`; the component version table shows signed available Core, updater and supervisor versions, actual observed source versions and database schemas. The recommended action is explicitly confirmed with the exact release and plan ID. It selects Core + Migrator only, Updater only, or Updater first then Core + Migrator based on newer independent versions. Supervisor version changes or missing identity are advisory; no supervisor mutation is offered. Incompatible Core and unknown newer Core protocols cannot be installed through the Core-only option.

One verified catalog check populates eligible independent Core/updater candidates with the same signed manifest digest. Advanced independent checks and installs retain the existing separate endpoints and invalidate the old recommendation; combined discovery failure does not prevent a separate eligible component check. Recommendations are not applied on page load, check, or polling. Pending operations and temporary status loss disable conflicting mutations, and status polling preserves the last observed progress through updater handoff without resubmitting anything. The final outcome is reported by the durable broker and component journals. The UI distinguishes preparation, handoff, Core activation, completion and interrupted/failed state.

Old brokers without the capability flag display the existing independent update controls, enabling migration from v0.0.7. Development remains manual Core-only; scheduled automatic installation remains stable same-schema Core-only. The backend retains all signed manifest, permission, conflict and migration checks. No new UI path replaces the supervisor, alters signing trust or bypasses confirmation.

The deterministic Node component test covers exact approval payloads and disabled actions. Browser smoke covers legacy fallback, recommended combined approval with exact plan ID, cancellation, temporary control service loss, mutation fencing, Core-only/updater-only options, incompatible/current catalogs and supervisor advisory. Native failure/recovery acceptance follows in 13AC.4–5. Schema 26 and release packaging are unchanged.


## 13AC.4: fail-closed handoff and restart reconciliation

The replacement broker re-reads the exact committed supervisor journal under the shared update lock, verifies the retained Ed25519 catalog against the original plan digest and pinned key, and checks the installed updater executable digest. It rechecks the supervisor identity and the original Core/source schema before delegating Core. Approval publication also rechecks installed versions and transaction history under the shared lock. Supervisor replacement is still a local operation.

Core activation records an optional plan ID in its existing filesystem transaction journal (not SQLite). Restart reconciliation recognizes a completed combined Core installation only when the active link, previous/next versions, schemas, committed transaction, approval ID and updater identity match. Older or ambiguous journals are reported as interrupted without automatic replay or database downgrade. A terminal failure/interruption clears cached candidates and disables automatic installation. Failed durable control-state writes retain the unfinished in-memory operation and mutation fence rather than reporting success.

Regression fixtures cover altered signed catalogs, invalid signatures, payload identity mismatch, persistence failures, stale candidate invalidation, and matching versus unrelated/legacy/interrupted Core transactions. Existing supervisor and migration/rollback tests remain applicable; real native handoff and release acceptance remain 13AC.5. Schema remains 26.


## 13AC.5: native release acceptance

The current-baseline Native Deployment CI exercises the authenticated management API against the real Core, root broker, updater replacement supervisor, migrator and systemd units. A runner-local TLS CONNECT fixture serves signed GitHub-shaped release catalogs without forwarding requests. Its disposable CA and proxy are scoped to the test updater service and removed before the final installer recovery check; no production endpoint, signing policy or trust-store configuration is changed.

The acceptance sequence checks updater-only (unchanged Core PID), wrong plan approval and changed signed catalog rejection, signed updater readiness failure and rollback with no Core download, successful updater-first combined replacement with exact Core journal ID and unchanged schema, Core-only (unchanged updater PID), and healthy updater retention after a later Core staging failure. It also asserts supervisor, pinned signing key, configuration, Vault key, administrator and database sentinel preservation. The existing browser smoke, migration and native activation rollback suites remain gates.

### Release and target-host checklist

1. Require both Go Foundation and Native Deployment CI to pass at the same commit. Dispatch the existing signed stable release workflow with the next unused version (anticipated v0.0.8), not an unsigned or development artifact.
2. Verify the release manifest and signature against the existing pinned public key. On v0.0.7, use the separate updater upgrade or signed local installer to introduce the component-plan-capable broker. The old updater cannot execute a combined plan.
3. In Update Manager, check the stable release and confirm the observed Core, updater, supervisor and schema (26), then explicitly approve the recommended action. Confirm the UI retains progress during service handoff and does not resubmit. Supervisor remains a manual/local upgrade.
4. Verify both services, active release symlink, installed updater identity, administrator login, existing data and configuration, SQLite integrity, and terminal journals. Compare component versions with the signed manifest. Test independent Core-only/updater-only recommendations with subsequent independently versioned signed releases; do not downgrade or republish a release tag for testing.
5. If failure occurs, inspect updater control, replacement and Core transaction journals before a new check. Never reset the database or force a reverse migration to recover an update. Keep a verified pre-upgrade backup and local recovery bundle available.

13AC implementation is complete at this checkpoint; CI and target-LXC acceptance are distinct gates. Schema 26, the release artifact structure and the installer modes are unchanged.


## 13AD: Debian LXC migrator sandbox correction

Target-host v0.0.7 and v0.0.8 upgrades failed before the migrator executed with systemd 226/NAMESPACE. The local installer successfully restored v0.0.7 and schema 26. Isolated LXC probes identified the full `InaccessiblePaths=/run` mask as the cause; the dedicated UID, system protection, private temporary directory and live data masks succeeded. A read-only temporary filesystem at /run succeeded with the real migrator's capabilities action and original AF_UNIX restriction. The host's transient-property parser rejects RestrictAddressFamilies=none, so this checkpoint does not introduce that change.

Preflight and actual migration actions now share the same sandbox options, using `TemporaryFileSystem=/run:ro` and retaining all other existing controls. The updater checks the signed candidate's capabilities, protocol, advertised target and supported actions in an empty private workspace before Core stop or activation intent. Failures are closed, include a transient unit journal reference and identify NAMESPACE status without logging candidate data or falling back to unconfined execution. The original staged-copy verification and rollback remain unchanged.

Unit and native regression fixtures cover the corrected sandbox options, capabilities validation, and a signed candidate whose preflight fails without changing Core PID or writing a transaction. Both CI workflows and v0.0.7-to-v0.0.9 signed all-component upgrade on the actual LXC remain required. Schema 26 is unchanged.
