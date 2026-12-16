# Stage 3 management foundation (3A–3C)

## Security boundary and threat model

The management plane and the future Flux data plane are distinct. Management
does not trust a source address, forwarded header, user-supplied identity, or
the fact that a request originates within an LXC container. Human, machine
client, Flux and internal identities have distinct principal kinds. Management
handlers require both an authenticated principal and an explicit action grant.
At 3A–3C the production handler supplied neither authenticator nor authorizer.
At 3D–3F authenticated human sessions and RBAC are available over HTTPS; see
[human security](stage-3-human-security.md). Anonymous access remains denied. There is no HTTP setup endpoint,
default password, public signup or trusted-proxy bypass.

The management server binds exclusively to loopback. Optional TLS is validated
before database initialization. Even with TLS, remote binding remains forbidden
until the authentication gate is complete. Use an SSH local forward for
development, never expose this bootstrap through a proxy. The independent
updater uses a separate loopback-only HTTP readiness listener; it only returns
health, version and schema, not user or service details.

The API uses a server-generated request ID, bounded headers/body, request
deadline, strict security headers and a fixed JSON error envelope. Future
mutation handlers must use the shared strict JSON decoder, reject unknown
fields, authorize before decoding and delegate to the orchestrator/store.
API pagination, revision preconditions and typed validators will be added
alongside list/mutation endpoints in subsequent phases. Public responses must
never echo raw errors, request bodies, credentials, session tokens, raw Flux
settings or Vault ciphertext. Use allowlisted typed response projections,
not generic database-row serialization. Diagnostic and security audit records
are distinct; audit events must use structured action, actor, target and result,
never passwords or tokens. Full security auditing and retention arrive in 3F.

Trust: root owns the installed binaries and updater. The service user owns
private SQLite state and is trusted to execute Conflux; compromise of that
account, root or the container host is outside the protection of the local
management bootstrap. Store files are local, not a network filesystem.
Unprivileged clients, adjacent services and unauthorized management users
are not trusted. Vault encryption and key provisioning will be implemented
in 3J–3L; a Vault table does not imply that Vault is operational.

## Local administrator bootstrap and recovery

For a native installation, provision the administrator as the service account,
with root authorizing the operation and the service stopped. Use a trusted
terminal; the password is entered without echo and confirmed. It is never
passed as an argument. For automation only, -password-stdin reads one bounded
line from a protected input stream.

    sudo systemctl stop conflux
    sudo flock -n /opt/conflux/.update.lock runuser -u conflux -- /opt/conflux/current/conflux -database /var/lib/conflux/conflux.db -bootstrap-admin admin
    sudo systemctl start conflux

The lock excludes concurrent updater operations. Do not run while an update
transaction is pending; inspect updater history first. The database directory
and existing database must be private and owned by the invoking account.
The command atomically creates a single administrator, role membership and
audit record. Repeated bootstrap is denied. Passwords are stored as salted
Argon2id hashes. Password policy at this checkpoint is 12–1024 bytes.

Recovery is local only, for an existing enabled administrator; it replaces the
password hash and removes existing sessions in a single audited transaction.
Use the same stopped-service and lock procedure, substituting
-recover-admin admin for -bootstrap-admin admin. Provisioning remains local. Stage 3D–3F adds HTTPS login and authenticated,
permission-checked password management for existing accounts.

## Listener configuration

Management defaults to 127.0.0.1:8443. For development, use:

    conflux -listen 127.0.0.1:8443 -health-listen 127.0.0.1:8444 -tls-cert /secure/cert.pem -tls-key /secure/key.pem

The TLS files are operator-provisioned; use a trusted certificate and restrict
the private key to the service account. On systemd, use a root-owned service
drop-in to pass the TLS flags and retain the existing database argument.
Do not switch management to a non-loopback address. Public /healthz reports
only ok/unavailable. The separate updater probe is:

    curl --fail http://127.0.0.1:8444/internal/ready

Schema migration 4 creates the private identity, authorization, credential,
Vault and audit tables. Most of those tables have no management operations
yet. The feature-specific operations and constraints will evolve during
3D–3L; no secret may be written into the Vault table until encryption is
implemented. All migration DDL is transactional, preserving existing Fluxes,
resources, revisions and drafts.

See [updater](updater.md) and [recovery](update-recovery.md) for the Stage 2 to
Stage 3 bridge. The native CI builds the last Stage 2 binary, installs it
with the compatible independent updater, then tests schema 3 → 6 migration,
persistence and same-schema rollback. Final production deployment remains
gated on Stage 3 authentication, TLS, Vault and privilege-boundary tests.
