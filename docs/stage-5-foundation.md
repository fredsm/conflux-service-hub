# Stage 5A–5C — HTTP Flux foundation

Status: configuration and scoped runtime preparation only. HTTP Proxy and
API Relay are still unavailable in the library; no new handler, network
listener, credential delivery, HTTP forwarding or streaming is enabled.
Schema 11 is unchanged. Existing Fluxes, management, Vault, TLS, listeners,
routing, signed releases and updater behavior are retained.

## 5A — Shared startup configuration

Native installations now create root-owned /etc/conflux/common.env (0640,
root:conflux). Both service units read it **after** their service-specific
files, preventing accidental overrides from those files.

    CONFLUX_DATABASE=/var/lib/conflux/conflux.db
    CONFLUX_HEALTH_LISTEN=127.0.0.1:8444

The core additionally reads /etc/conflux/conflux.env; the independent
updater reads /etc/conflux/updater.env, which remains root-only when used
for GitHub credentials. Do not move the GitHub token into common.env.

CLI flags override environment defaults; unset environment variables fall
back to the historical built-in defaults (local core development uses
data/conflux.db, native updater uses /var/lib/conflux/conflux.db).
The core now accepts CONFLUX_LISTEN, CONFLUX_DATABASE,
CONFLUX_HEALTH_LISTEN and CONFLUX_VAULT_KEY_DIR in addition to existing
management ingress variables. The updater accepts CONFLUX_DATABASE
(or -database) and CONFLUX_HEALTH_LISTEN (or -health-address). An updater
database path must be absolute and canonical. Keep the database within
the native state directory unless explicitly provisioning matching
permissions and sandbox paths for both services. Custom health addresses
must remain loopback. A standalone CLI invocation does not read systemd
environment files automatically; pass matching flags or variables.

Before recording an update transaction or stopping the running service,
the native updater verifies that its selected database file is actually
open by the current core process, using the Linux process file
descriptors and file identity. If the check cannot be performed, or
the selected path is wrong, activation fails closed. Verify the database
again on successful activation and rollback. New transaction journals
carry the selected path, and recovery refuses a different path; legacy
pending native transactions can be recovered using the historical
default path. As before, do not change systemd configuration or move
persistent files during an update or recovery.

### Existing v0.0.4 LXC

A normal signed upgrade with the existing unit files/default database
path remains compatible. The stage package has no added archive member:
install.sh generates common.env on fresh installs, so the existing
updater can still extract the core binary. The updater binary, installer
and service units are **not** installed by a normal core upgrade.

After the new core has been successfully activated and its version and
database verified, perform this one-time root-maintenance procedure
using files from the matching verified release or trusted source checkout:

1. Disable automatic installation and ensure no update/recovery is
   pending. Back up /etc/conflux and the current units and independent
   binary. Preserve the current versioned core release and take
   coordinated offline database and Vault-key backups.
2. Stop the updater control service and core. Follow the existing
   /opt/conflux/.update.lock maintenance convention while replacing
   the independent updater and units. Do not run the fresh installer.
3. Install common.env from deployments/common.env (root:conflux 0640),
   using the actual existing database and probe settings. Preserve the
   existing conflux.env and updater.env, including trusted proxy and
   private repository settings. Remove conflicting overrides from
   service-specific files or systemd drop-ins. Install matching
   conflux.service and conflux-updater-control.service as root:root 0644,
   and the matching verified updater binary as root:root 0755.
4. Run systemctl daemon-reload; start core; verify the loopback readiness
   probe and management UI; start the independent updater control service
   and verify its UI status. Restore update preferences only after checks.
5. If rolling back to a core that predates this configuration, restore
   its matching legacy unit (explicit database/listen flags) as well.
   Do not move the database or Vault keys during this procedure.

No existing database or management configuration is migrated
automatically by Stage 5A.

## 5B — Typed HTTP draft settings

Use the existing protected Flux draft API, with one typed managed
upstream ID repeated exactly in resourceRefs. Unknown or duplicate
settings keys, plaintext credential values, ambiguous paths and
unsupported dependency types are rejected. Opaque settings of other
capabilities remain redacted and unavailable. Empty drafts remain
possible as before, but cannot pass HTTP configuration validation.

Example definition in PUT /management/v1/flux-drafts/routing:

    {
      "apiVersion": "conflux/v1alpha1",
      "id": "routing",
      "name": "Routing relay",
      "type": "api-relay",
      "enabled": false,
      "runtime": "embedded",
      "resourceRefs": ["routing-origin"],
      "settings": {
        "upstream_id": "routing-origin",
        "methods": ["POST"],
        "path_mode": "fixed",
        "upstream_path": "/route",
        "query_mode": "none",
        "streaming": true
      }
    }

Wrap the definition with base_revision and expected_token as in
Stage 3. The upstream must first be registered in Connectivity.

Options:
- methods: supported explicit methods; proxy defaults to GET/HEAD,
  relay requires an explicit list.
- path_mode: preserve, strip-prefix, replace-prefix, fixed. The latter
  two require canonical upstream_path. Relay defaults to fixed.
- query_mode: preserve, none, allowlist; query_allowlist required for
  allowlist. Relay defaults to none.
- request_header_allowlist, response_header_allowlist: permitted names
  only. Reserved framing, gateway identity, authorization and cookie
  headers are rejected. No arbitrary header value is accepted.
- auth_mode: none, basic, bearer, api-key. Authenticated configurations
  require exact matching auth_ref in secretRefs and a granted compatible
  Vault record. api-key additionally requires auth_header. These are
  configuration metadata only; credential delivery remains Stage 5H.
- max_request_bytes (1 MiB), max_response_bytes (64 MiB), streaming
  (false), connect_timeout_seconds (5), response_header_timeout_seconds
  (15), request_idle_seconds (30), response_idle_seconds (60),
  max_duration_seconds (300), max_concurrent_requests (16). Configured
  sizes and timeouts are bounded. They do not change ingress behavior
  until the corresponding forwarding and streaming phases.

Typed settings are returned by authenticated draft/detail APIs in
normalized form. The console preserves typed settings on edits; full
typed forms are planned for 5N. Do not put secrets into paths, names,
or header/query names.

## 5C — Scoped dependency preparation

The core registers an HTTP-specific configuration resolver before
restoring Fluxes. It receives only the declared definition, validates
the exact typed upstream, grant/type metadata for optional credentials,
and the current Stage 4 TLS and egress configuration using actual
management/readiness binds. It returns an observed upstream revision,
not a client, decrypted credentials or network test. Legacy opaque
resources, missing/incorrect kinds, absent CIDRs and protected literal
destinations fail verification.

A valid HTTP draft reports valid=false (legacy activatable flag),
configuration_valid=true, activatable=false, code=capability_unavailable,
upstream_revision and network_tested=false. Activation still rejects
both capability types; the existing runtime dependency guard continues
to reject unsupported dependency delivery globally.

The trusted in-process future DoFluxUpstream entry checks exact desired
enabled Flux revision, declared upstream and configured HTTP method
in the same transaction as outbound TLS/egress client construction.
It is not called by any production request handler at this checkpoint;
credential-dependent clients are refused pending 5H. Future adapters
must hold the admitted runtime request lease and construct sanitized
requests; the upstream transport still enforces its registered origin
and network policy on dial. No new capability factory is registered
until actual handlers are implemented.

CI covers environment defaults, typed validation, unavailable lifecycle,
upstream preparation and scoped client guards, native environment startup
with legacy baseline compatibility and mismatched database rejection.
Stage 5D–5F will implement actual forwarding.
