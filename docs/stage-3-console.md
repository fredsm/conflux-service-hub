# Stage 3M–3R: Management console and deployment gate

## 3M — Flux configuration and lifecycle API

Human sessions with FluxRead may list desired and observed state, fetch a definition, list drafts, and view paginated history. Only FluxWrite (administrator/operator) can mutate; all mutations require HTTPS, CSRF and recent password authentication. The store checks the session and permission in the same SQLite transaction as the mutation and audit entry.

- GET /management/v1/fluxes/{id}
- GET /management/v1/fluxes/{id}/history?after=N&limit=50
- GET /management/v1/flux-drafts and /flux-drafts/{id}
- PUT /management/v1/flux-drafts/{id}: definition, base_revision, expected_token (empty for a new draft).
- DELETE /management/v1/flux-drafts/{id}: raw current draft token in If-Match.
- POST /management/v1/flux-drafts/{id}/validate and /activate: body {"token":"..."}.
- POST /management/v1/fluxes/{id}/enabled: enabled, expected_revision.
- POST /management/v1/fluxes/{id}/rollback: target_revision, expected_revision.

Drafts are separate from desired state. A draft token binds its contents and original desired revision; stale writes/activation fail with 409. Rebase deliberately uses the latest base revision after editing the draft. Activation creates a desired revision, then attempts runtime reconciliation. A persisted revision with failed activation returns HTTP 202 and activation=failed; inspect observed state rather than assuming the service is running. Rollback creates a new revision and never erases history. The audit entry records the desired-state commit; the lifecycle journal separately records runtime success/failure.

New Flux drafts may use planned library types. They cannot activate until the runtime has a registered capability and can enforce its references. Stage 3 does not register dummy services. Arbitrary settings are rejected by management until later typed capability schemas; use explicit Vault references, not plaintext credentials. Legacy opaque settings are not returned through management definition endpoints. Machine bearer tokens still access only the original four summary read routes, not configuration details or writes.

## 3N–3O — React management console

The UI is embedded in the Go executable, with production React and ReactDOM 18.3.1 browser distributions, their MIT notices, and npm integrity-locked dependencies under web/. No Node.js, CDN, telemetry, external fonts or Docker are required on the LXC. The UI includes overview, catalog, desired/observed Flux status, draft creation/edit/rebase/validation/activation/discard, enable/disable, history and rollback. Capability availability is displayed explicitly.

Development verification: npm ci --prefix web, bash web/verify-assets.sh, node --check internal/management/web/app.js, and browser smoke using Playwright. The browser smoke uses mocked responses; the Go API tests and native smoke verify real HTTP and persistence.

## 3P–3Q — Security and system screens

The console provides user creation/edit/enable/disable/password reset and predefined role views; client creation/edit/enable/disable, credential issue/rotation/revoke (one-time token display); policy editing/deletion and simulation; Vault create/edit/rotation/version history, grants and protected deletion; own/all sessions, revocation, audit log, account password change and explicit reauthentication. UI visibility is a convenience; all authorization remains server-side. Sensitive API payloads and credential tokens are not stored in localStorage/sessionStorage, URL parameters or logs. Master-key rotation and bootstrap/recovery remain local operator procedures.

## 3R — Native first deployment on Debian/Proxmox LXC

Build a trusted local release (Go 1.25 recommended), or use the CI artifact appropriate for your LXC architecture. The embedded console travels with the binary. On a fresh Debian LXC with systemd, as root, from a trusted checkout with matching binaries:

    make build
    bash deployments/install.sh bin/conflux 0.0.1-dev bin/conflux-updater

Provision the administrator while the service is stopped:

    runuser -u conflux -- /opt/conflux/current/conflux -database /var/lib/conflux/conflux.db -bootstrap-admin admin

Supply a trusted certificate whose SAN matches the management address, with the key readable by the conflux group only. For temporary lab use a self-signed localhost certificate may be created and explicitly trusted on the client; do not bypass verification or expose the port publicly:

    umask 077
    openssl req -x509 -newkey rsa:3072 -nodes -days 30 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -keyout /etc/conflux/tls.key -out /etc/conflux/tls.crt
    chown root:conflux /etc/conflux/tls.key /etc/conflux/tls.crt
    chmod 0640 /etc/conflux/tls.key /etc/conflux/tls.crt

In /etc/conflux/conflux.env set (uncomment the supplied lines):

    CONFLUX_LISTEN=127.0.0.1:8443
    CONFLUX_TLS_CERT=/etc/conflux/tls.crt
    CONFLUX_TLS_KEY=/etc/conflux/tls.key

Start and check:

    systemctl enable --now conflux
    systemctl status conflux --no-pager
    curl --fail --cacert /etc/conflux/tls.crt https://127.0.0.1:8443/healthz
    curl --fail http://127.0.0.1:8444/internal/ready
    journalctl -u conflux -n 50 --no-pager

From your workstation, use an existing authorized SSH account:

    ssh -L 8443:127.0.0.1:8443 user@LXC-IP

Trust the lab certificate or CA through your client trust store, access https://localhost:8443, and sign in. The management listener remains loopback-only and the updater readiness listener is separate. TLS termination at an external proxy without HTTPS to Conflux does not satisfy the session security boundary. Never open the readiness listener to the LAN.

Test: create a disabled planned Flux draft, confirm validation rejects activation; create a restricted client and grant policy; create and rotate a Vault test secret and check metadata-only responses; restart service, verify persistence; inspect audit; back up the SQLite database and Vault key directory separately while stopped. Use the signed independent updater for subsequent upgrades. Real Proxmox LXC compatibility and actual network service delivery remain separate gates.
