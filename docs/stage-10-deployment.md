# Stage 10M–10O — external deployment preparation and installation adapter

Schema 17 is unchanged. This is deliberately separate from the independent CONFLUX self-update manager. Core does not execute external binaries, spawn an installer, change systemd units, receive installer credentials, or make application lifecycle observations.

## 10M — Host-provisioned targets

Optional Core setting: CONFLUX_ENABLE_SOFTWARE_DEPLOYMENT=true (requires CONFLUX_ENABLE_SOFTWARE_ACQUISITION=true). Default false. Linux only; the Core identity cannot be root, the installer UID or application UID. Root provisions /etc/conflux-app-targets (root-owned, no group/other writes), one <target-id>.json per target, public metadata only. Every ancestor is descriptor-checked; no symlinks or non-regular files. Maximum 64 targets and unique installer/application UIDs across targets. The JSON fields:

- id, software_id, platform (os: linux, arch: amd64 or arm64), adapter: raw-elf
- installer_uid and app_uid: distinct numeric non-root IDs >=100, distinct from Core and updater identities
- sha256: independently approved lowercase SHA-256 OR public_key: canonical base64 Ed25519 public key, not both.

The host administrator creates a distinct no-login installer and application account per target, without root groups, sudo, capabilities, access to Core data, or access to the updater socket. The config directory must be readable by Core and installer but writable only by root. Root provisions /var/lib/conflux-apps (root-owned mode 0755) and each /var/lib/conflux-apps/<target-id> (installer-owned mode 0755). App cannot write installer files. Do not approve either directory as a generic file/CDN storage root; Core excludes them when planning is activated. Do not expose installer accounts to network authentication. The host catalog is re-read on planning and before staging publication; changing the target changes its fingerprint.

## 10N — Deployment records and handoff

Authenticated management endpoints under /management/v1/software:
- GET /targets (host catalog and planning availability)
- GET /deployments, /deployments/{id}, /deployments/{id}/revisions/{revision}
- PUT /deployments/{id}: target_id, publication_id, publication_revision, expected_revision (0=create).
- POST /deployments/{id}/export: revision. Returns an exact portable plan with publisher proof if present.

Mutations/export require recent administrator authentication, CSRF and live provisioning. One deployment ID per target; immutable revision history pins the artifact digest and software revision and cannot be retargeted. Only a currently enabled exact publication with scoped verification, matching architecture and independent host trust can produce a plan. Export rechecks all current revisions and trust, compares with the original plan and audits the result. Metadata reads do not return publisher proof. The export is a handoff, not a bearer credential or authorization to execute. The offline agent cannot know whether a publication was later disabled or a Core session revoked; the local operator and current host trust authorize offline staging. Online command admission and authenticated lifecycle observations are later phases.

## 10O — Native inactive binary adapter

Build the separate tool from source with go build -trimpath ./cmd/conflux-install-agent. Root installs the tool outside writable application directories. Standard CI compiles both Linux architectures; it is not packaged in the signed Core/updater archive or installed automatically yet (10V–10X).

An administrator exports the current plan, retrieves the artifact through the existing scoped HTTPS publication endpoint, and invokes the tool under the provisioned installer UID, with a local plan JSON and the artifact on standard input:

    conflux-install-agent --target app-one --plan plan.json < artifact.bin

The adapter uses a fixed target root and no request-supplied paths, command lines, service names, usernames or arguments. It refuses root and elevated capabilities, checks architecture and independent host SHA-256/signature, bounds the input to the exact size, validates a bounded ELF64 executable/program header, hashes the staged bytes, sets mode 0555, fsyncs and atomically renames with no overwrite to binary-<digest>. Repeated staging verifies the existing version. No active symlink is created and no process starts. A directory flock serializes stage operations; 16 slots, 4 GiB aggregate and 128 MiB free-space reserve bound installation. An interrupted operation may leave a stage-* file; unexpected entries fail closed. The host operator should inspect and remove only confirmed stale stage files with the installer stopped. Installed versions are not yet automatically removed.

Only raw Linux ELF is supported. Archives, Debian packages, package managers, scripts, arbitrary commands, root installation, service start/stop, health checks, rollback, remote agents and native signed-release integration are excluded. Stage 10P–10R adds lifecycle and rollback; 10S–10U authorization/audit/automation; 10V–10X UI and native integration.

## Verification

Run both existing CI workflows. Standalone trust/format/atomic-install tests and deployment revision/reference tests are included. LXC acceptance should provision isolated users, confirm wrong UID and root refusal, test pinned and signed artifacts and verify that staging leaves current external services, Core and updater untouched.
