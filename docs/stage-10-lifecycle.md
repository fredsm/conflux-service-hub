# Stage 10P–10R — external software lifecycle and rollback

Schema 17 remains unchanged; existing software_jobs, software_operations, deployment history and observations are now populated. The CONFLUX self-updater is unchanged. Core cannot invoke systemctl, run external executables, access receipt private keys or mutate host activation roots. Existing acquisition/deployment opt-ins remain required; lifecycle is available only for explicitly provisioned targets.

## 10P — durable operation handoff

A target's optional lifecycle object contains receipt_key (base64 Ed25519 public key), health_seconds (5–60), health_port (0 for process-only health or a fixed loopback port >=1024), and optional rollback_sha256. The latter independently approves a previous digest for a pinned-digest target. Signed targets require the current host publisher key to validate historic manifests. Changing target provisioning changes its fingerprint; create a fresh deployment revision against the current publication before activation.

Management API (HTTPS human session, recent administrator authentication, CSRF, execute or rollback permission as appropriate):
- POST /management/v1/software/deployments/{id}/operations with kind (activate or rollback) and revision. Activation requires current desired revision and enabled current publication. Explicit rollback requires an earlier **previously reported healthy** revision, current host trust, retained verified bytes and valid registry/definition/key state.
- POST /management/v1/software/operations/{id}/export returns the exact offline request.
- POST /management/v1/software/operations/{id}/receipt imports the signed host result.
- GET /management/v1/software/operations/{id}, GET /deployments/{id}/operations and GET /deployments/{id}/observation provide bounded metadata and **last reported**, not continuously live, observations.

Each request has a random ID, monotonically increasing per-deployment sequence, exact candidate and previous plan, target fingerprint and durable pending job/operation. No second operation while requested or recovery-required. Receipts are Ed25519-signed over the request hash, sequence, status and observed revision/digest; Core checks the exact binding and current root provisioning. Duplicate identical receipts are idempotent. No machine bearer token may mutate these endpoints. Retention pins both previous and candidate through immutable revisions and operations.

## 10Q — isolated native activation and health

A separate root-only, one-shot host CLI (conflux-app-lifecycle) is intentionally **not** the non-root installation agent. Root explicitly invokes it; no Core sudo, socket, agent listener or systemd permission. The host must provision:

- /var/lib/conflux-app-active and /var/lib/conflux-app-active/<target>, root-owned mode 0755; no writable app or installer access.
- /etc/conflux-app-lifecycle-keys, root-owned mode 0700; <target>.key mode 0600 containing canonical base64 32-byte Ed25519 seed, matching the configured receipt public key. Do not put this key in Core, Vault, repository or general storage.
- A root-managed unit named conflux-app-<target>.service with numeric User matching app_uid, fixed ExecStart=/var/lib/conflux-app-active/<target>/current, Type=exec (or simple), NoNewPrivileges=yes, DynamicUser=no, and no privileged hooks, ambient capabilities or privilege escalation. Restrict the app's filesystem, data directory and service permissions independently. The unit should be disabled until lifecycle has successfully activated it; host operator owns boot policy. Unit configuration itself is trusted root provisioning.

First stage candidate using conflux-install-agent as before. Export operation request, then as root invoke the separately installed trusted lifecycle binary:

    conflux-app-lifecycle --target app-one < operation.json > receipt.json

It independently verifies current host trust and previous approved plan, copies installer-owned binary into an independently hashed root-owned immutable slot, verifies ELF architecture, serializes with flock and durably writes pending journal before stopping the exact fixed service. A root-controlled current symlink switches atomically, never to an arbitrary path. Root invokes only absolute /usr/bin/systemctl for the fixed unit, not the executable itself. Health requires three consecutive observations of the running unit's MainPID executable and process UIDs matching the root-owned binary and provisioned application user; optional no-proxy/no-redirect HTTP GET to 127.0.0.1:<health_port>/healthz must return 2xx. This is bounded startup health, not functional or continuous monitoring. Root slot capacity: 16 versions, 4 GiB, 128 MiB free-space reserve. Core excludes activation and key roots from storage when deployment planning is enabled.

## 10R — rollback and recovery

On activation or health failure, stop the candidate, select the independently authorized previous version and start/verify it. If no previous version exists, stop and remove current selection. Returned states: healthy, rolled-back, failed (no active version), recovery-required (unknown, no healthy claim). The root-owned journal records a pending operation before any service mutation and persists final receipt before output. Interrupted requests may be rerun using the exact same operation file; pending journal forces conservative recovery to previous version instead of retrying activation. A recovery-required receipt blocks new operations until the same request returns a signed rolled-back/failed receipt. An already finalized request returns the stored signed receipt. Re-export of a requested activation also rechecks live publication trust; an operator must preserve the original operation file for recovery if the publication is revoked later. The previous version must be trusted before initiating an upgrade; revoked previous trust blocks upgrade rather than risking impossible rollback.

This is an offline operator-approved handoff. Core cannot retract an already exported request or guarantee live health or stop a manually launched host operation. If trust provisioning changes during a pending operation or the journal/host state is inconsistent, stop and reconcile locally with the host administrator; no automatic bypass or destructive recovery. A failed preflight leaves Core request pending so the exact request can be retried after correcting provisioning. No automatic operation expiry/cancellation while the exported request could still run. Root must maintain and inspect stale copy/journal/select temporary files and unused root slots. Application data migration/rollback is not implemented.

Both helper binaries remain manually installed from source until 10V–10X signed native packaging. Run Foundation and Native CI; separately validate real Debian LXC systemd unit, UID isolation, /proc MainPID visibility, successful upgrade, unhealthy rollback, invalid receipt and crash recovery before activating a real application. No external app or native systemd service is modified by CI unit tests.
