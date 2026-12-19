# Stage 9V–9X — Native deployment and acceptance

Database schema **16**; release format and the two-binary distribution are unchanged.
Independent execution is intentionally narrow, explicitly opted in and Linux-only.

## 9V — Deployment activation

Existing installations require no settings or schema changes. In a native
Debian/Proxmox LXC, Core runs as the existing non-root conflux user. Its
root-controlled environment file (/etc/conflux/conflux.env) may contain:

    CONFLUX_ENABLE_WORKERS=true
    CONFLUX_ENABLE_INDEPENDENT_INGRESS=true

These are independent switches; omitted or false means disabled. Other values
are startup errors, not silent fallback. The unit's private /run/conflux
directory (0700) already exists on Stage 8 installations. The worker broker
uses /run/conflux/worker.sock (0600), plus short-lived child dispatch sockets.
For non-systemd development only, CONFLUX_WORKER_RUNTIME_DIR may point to a
pre-created absolute clean private 0700 directory with safe ancestors, owned
by the running user; it is rejected unless workers are enabled. Core never
removes an existing or stale broker socket on startup. The IPC directory is
excluded from approved storage roots. Root or non-Linux opt-in is rejected.
An opted-in supervisor which cannot open its broker prevents daemon startup;
individual desired assignment/bind failures remain visible in diagnostics
and retry normally. Management/probe listeners never become child-owned.

Restart Core after changing the environment. Open Worker groups and configure
an enabled zero-resource-limit group, or use dedicated placement. Save and
validate a dependency-free static Direct Handler draft, then activate. The
management UI cannot change the deployment gate, executable or socket path.
The supervisor reconciles persisted desired worker placements on startup.
With the opt-in removed, those placements stay unavailable (not silently
executed embedded); explicitly repin them to embedded if desired.

Independent ingress changes only the owner of configured HTTP(S) listening
sockets. Core still owns every accepted connection's TLS/mTLS, routing,
authorization and dispatch. SFTP, management and updater readiness remain
unchanged. Neither flag permits arbitrary process launching.

## 9W — Lifecycle and signed upgrades

Fresh installations ship the updated systemd unit, which keeps the existing
non-root account, ProtectSystem, private runtime directory, and 30-second
stop timeout. KillMode=mixed sends TERM to Core initially, then ensures
remaining cgroup processes are killed if shutdown cannot finish. The runtime
directory is not preserved. On TERM Core stops reconciliation, drains
management and HTTP service admission with a bounded context, then cancels
the worker reconciliation loop and waits for workers and IPC shutdown before
closing the broker and store. No live transfer migration or seamless
zero-downtime update is promised; connections can be interrupted.

**Existing installation:** the independent Update Manager does not replace
installed systemd units or environment files. Before enabling the new modes,
first upgrade to the signed Stage 9 release while still embedded, and use
a root-controlled drop-in via systemctl edit conflux.service:

    [Service]
    KillMode=mixed
    SendSIGKILL=yes
    RuntimeDirectoryPreserve=no

Run systemctl daemon-reload, then enable the switches and restart Core.
Confirm the existing unit has RuntimeDirectory=conflux,
RuntimeDirectoryMode=0700 and TimeoutStopSec=30. Retain the separate updater
control service and loopback readiness probe; do not expose their endpoints.

The Update Manager continues to use a synchronous systemctl stop before
backup and release switch, then starts Core and verifies the expected release
and schema using its existing process-aware readiness check. Children launch
from /proc/self/exe, hence the same executable image as their parent, not a
separately upgraded executable or the changing current symlink. The existing
signed archive contains Core, Updater and fresh-install deployment files;
no separate child manifest, process installer, or updater credential is
needed. Rollback restores the previous release/database per existing update
policy; flags are local environment settings and are not rolled back. Before
rolling back to a release without Stage 9 support, disable the new switches
and migrate/disable desired worker placements if applicable. The readiness
probe checks Core and its DB/Vault, not the availability of every desired
Flux/worker/listener. Inspect the worker and listener diagnostics separately.

## 9X — Verification and LXC acceptance

Foundation CI includes strict deployment configuration tests, existing worker
and ingress IPC/authorization/failure tests, and a real daemon smoke script
that checks default-off, bad configuration and occupied socket refusal,
admin-authenticated activation, process identity, stop cleanup and desired
worker restore after restart. Native Deployment CI remains the signed package,
updater and rollback gate. Run both workflows at this checkpoint.

On the LXC (separate Nginx proxy and existing TLS configuration unchanged):

1. Verify normal signed upgrade first in embedded mode; check readiness,
   management login, existing Fluxes, CDN range/cache and file services.
2. Apply the drop-in and opt in to workers. Verify /run/conflux permissions,
   worker status PID and exact revision. Activate dedicated and shared static
   Direct Handlers and validate authorized and denied service requests.
3. Opt in to ingress and verify HTTP/HTTPS listener status now shows independent
   owner/PID; confirm TLS/mTLS and authorization still enforced. Test port
   conflict and child termination/recovery in a disposable test configuration.
4. Stop Core in a maintenance window; verify no child remains in the service
   cgroup and no broker socket remains. Start again and observe new process
   IDs/desired revision restoration. Exercise forced termination in a lab.
5. Stage and install a subsequent signed compatible release through the UI
   with opt-ins on. Check the new executable, readiness schema, child PIDs,
   no old child processes and desired placements restored. Test rollback on
   a disposable LXC backup. Check other services after restart.
6. Disable both opt-ins and restart; verify no workers start, configured
   independent placements fail closed, and embedded service operation remains
   available. Do not delete sockets in a running instance.

Actual systemd/cgroup behavior, unprivileged LXC, reverse proxy and real
upgrade/rollback acceptance must be verified in the target environment.
CI tests are not a substitute for that acceptance.

## Supported boundary

Process separation is not an OS sandbox: the children share Core's UID and
the service cgroup. No per-group memory or CPU quota enforcement exists;
nonzero configured limits reject worker activation. Only dependency-free
static Direct Handler execution is currently supported. Proxy, Relay,
Transform, CDN cache/storage and transfer/Vault-backed operations stay under
Core ownership. More capable workers require a future explicit scoped
capability and isolation implementation. There are no arbitrary scripts,
remote agent execution, new privileged launchers or additional exposed ports.
