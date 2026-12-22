# Stage 13V–13X — Operations, acceptance and release readiness

Schema remains **26**. No new listener, service, privileged broker, database migration,
or deployment prerequisite. The updater continues to own signed upgrades and rollback.

## 13V — consolidated Operations console

The existing authenticated management UI has an Operations page for all built-in human
roles. It uses the existing SystemRead and EventsRead APIs: component health, current
process and database statistics, disk reserve status, network budgets, workers and remote
agents, and bounded lifecycle/request-trace history. Filter and page through typed values
and export only the current filtered page. Unknown values are not fabricated; process
counters reset on restart, and traces remain opt-in. Durable security audit remains
separate. The administrator can navigate to the existing Update Manager. No browser
command execution, Vault key export, backup creation or restore activation is exposed.

## 13W — acceptance fixtures

- Go Foundation: existing unit, race, static and browser regressions; Operations
  admin/viewer visibility, typed filtering, pagination, export and disabled tracing.
- Native Deployment: existing upgrade/rollback matrix plus the previous schema-26
  baseline; TCP, UDP, mTLS forwarding, concurrent observability and bounded resource
  accounting under mixed traffic. The fixture uses an eight-second mixed-service run
  by default, creates and verifies a live operational recovery bundle, stages it in
  a fresh directory, boots the recovered DB/keyring and verifies mTLS forwarding,
  then restarts the untouched original and checks retirement/session release.
- For an extended isolated Linux fixture (non-root, OpenSSL and Python available):

```sh
go build -o /tmp/conflux-stage13 ./cmd/conflux
CONFLUX_STAGE13_SOAK_SECONDS=600 python3 deployments/test-stage11.py /tmp/conflux-stage13
```

Duration range 5–3600 seconds. This is a synthetic fixture, not a load generator
against a deployed or public service. It makes temporary local certificates and
state and does not touch a real deployment. It does not certify production
throughput or prove absence of resource leaks. See [performance baseline](stage-13-performance.md)
for repeated measurements and offline profiling.

## 13X — release gate and target LXC acceptance

The Stage 13U audit reported five Go standard-library advisories on Go 1.26.11
(GO-2026-7037, GO-2026-7039, GO-2026-7049, GO-2026-7051, GO-2026-7052)
and zero npm production advisories. The build, test and release toolchain is
pinned to Go 1.26.12, the patched version identified by the scanner. Re-run and
inspect the new raw reports: do not infer a clean audit from a version change.
Developer CI reports findings and fails incomplete scans. Signed-release packaging
fails on either incomplete scans or any reported advisory, including module-level
findings. New findings require remediation followed by a fresh scan; there is
no automatic exception or dependency rewrite.

Before production rollout, record exact commit, schema, architecture, LXC CPU/RAM
limits, filesystem, Go version, scan reports and operator/date. Require:

- [ ] Both development CI workflows green at the candidate commit and audit clean.
- [ ] Verify effective native identities, systemd restrictions, updater socket peer,
  Nginx TLS/assertion policy, firewall exposure and bind approvals.
- [ ] Baseline repeated idle and mixed-load CPU, RSS, disk, network budgets and
  latency on the target LXC; review resource ceilings and reconcile errors.
- [ ] Confirm live health, worker/agent recovery, credential revocation, trace
  opt-in/redaction and role-limited Operations/history/export.
- [ ] Test external storage, transfers, cache, processing, and service continuity
  with representative native workloads; test stop/start within shutdown budget.
- [ ] Follow [local maintenance and recovery](stage-13-maintenance.md):
  off-host protected backup, integrity and manifest verification, restore drill
  in a separate LXC with matching Vault keys, then validate authentication, TLS,
  policies and external state. Never overwrite the production state for a drill.
- [ ] Verify signed amd64/arm64 packaging and manifests; test fresh install,
  UI-led update, health failure rollback and schema preservation on a disposable LXC.
- [ ] Archive acceptance measurements, audit summary, backup/rollback evidence
  and operator sign-off before tagging/promoting the release.

Implementation and test fixtures are not a production sign-off. Target LXC
acceptance and release signing/publishing are explicit operator checkpoints.
