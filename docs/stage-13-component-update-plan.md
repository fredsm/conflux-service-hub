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
