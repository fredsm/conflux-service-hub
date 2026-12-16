# Stage 4M–4O — Connectivity console and operational verification

Stage 4 completes the connectivity and security foundation. Actual HTTP
proxy/relay, CDN and other application Flux adapters are still planned.
Schema remains 11; these changes add no persistent tables or configuration
fields.

## 4M — Management console

The embedded React console uses the existing HTTPS session, RBAC, CSRF,
recent-authentication and revision-checked APIs. No external browser
packages or separate UI server are required.

| Page | Operations |
|---|---|
| Resources | Create/edit/delete upstream and storage definitions. Explicit origins, destination CIDRs, loopback/plain HTTP flags, upstream TLS trust and optional client identity; pre-mounted storage root and write intent. |
| Listeners | Create/edit/delete, explicit enable/disable, configured and observed revision, bind address, transport/authentication mode and stable failure reason. |
| Routes | Create/edit/delete host and path-prefix mappings, target Flux and exact scope action. Preview matching without dispatch. |
| Certificates & trust | Stage public CA bundles and atomic TLS keypairs in Vault, create/edit/delete version-pinned trust and certificate profiles, check current TLS material and view fingerprints and expiry. |
| Clients | Existing bearer credentials plus public client certificate enrollment, expiry, scopes, fingerprint, trust, last use and revocation. |
| Connectivity diagnostics | Observed listener lifecycle, aggregate counters, protected binds and reconciliation status. |

Administrators can change connectivity resources. Operators and Security
Administrators have read-only connectivity access (including previews).
Administrators and Security Administrators can import/rotate Vault material
and administer client credentials. Viewers cannot access connectivity or
security administration. The UI is a convenience; the backend enforces
these permissions independently. No new machine-token management access is
granted.

The certificate import UI accepts public PEM text and reads the private
key from a local PEM file only at submission. Private key contents are not
rendered, retrieved, logged or placed in browser storage by the console.
Vault encrypts the submitted atomic keypair. Use the local HTTPS management
session and a trusted operator device. A new Vault version does not repin
an existing TLS profile; the profile must be edited and revalidated using
its current revision. Client enrollment accepts public PEM only; the client
private key never enters Conflux.

## 4N — Diagnostic and preview API

All new endpoints require the human ConnectivityRead permission and HTTPS.
There is no public diagnostics listener or unauthenticated endpoint.

* GET /management/v1/connectivity-diagnostics — snapshot of the process-local
  service manager. Includes process start/sample times, desired/observed
  listener revisions and states, configured protected management/probe
  addresses, last reconcile attempt/success, total sweeps and registry
  errors, and bounded counters.
* GET /management/v1/connectivity/{id}/transport-status — configuration-only
  upstream validation of explicit egress settings, literal addresses and
  protected binds, TLS trust and pinned client certificate. It uses the
  same builder as the runtime; returns network_tested=false. It never
  resolves DNS, opens a socket, follows redirects, sends credentials,
  or tests application availability. Hostname-based destination policy is
  checked on every later real DNS lookup and dial.
* POST /management/v1/connectivity-route-preview — read-only route matching,
  CSRF-protected, with input listener_id, canonical host (no port), canonical
  path and supported HTTP method. Preview reports matched route ID/revision,
  rule, desired listener enablement, required authentication/scope, method
  compatibility, whether the host is declared in the selected certificate
  profile, and desired target existence/state/revision. Shared reserved
  paths and route method rules match real ingress behavior. Preview does not
  perform a handshake, client or policy admission, or observe a live target;
  it is not a traffic authorization result.

Per-listener counters count HTTP requests received, admissions of an
authorized request to an enabled desired Flux, completed dispatch calls,
invalid requests, authentication and policy denials, no route/unavailable
outcomes, active/peak requests, accepted/active/peak TCP connections, and
TLS generation/SNI guard rejections. The latter is not a complete count of
native TLS handshake failures. Dispatched is not a successful application
HTTP status; counters may overlap (e.g. a successful admission followed by
unavailable dispatch). In-flight counters are sampled independently and
may differ briefly. No per-request path, peer address, header, payload,
token, certificate material or error text is retained; no unbounded labels
or per-client counters are created. Counters survive listener rebinds for
the same registry ID, reset on process restart and are discarded on deletion.
Outbound counters record attempts, configuration rejects, transport failures
and opened responses, not application success. Reconcile errors indicate a
failed registry sweep, not an individual port bind failure; the individual
listener state reports the latter.

The console polls observed status every five seconds while visible and
shows the sample time. Failed samples are clearly marked, and a new desired
listener revision is pending until its observed status arrives.

## 4O — Verification and LXC acceptance

CI checks the embedded assets and browser workflows, real service TLS/mTLS
connections and revocation, live routing and method restrictions, redacted
counter accuracy under concurrency, protected-preview API permissions,
configuration-only egress validation, native signed install/upgrade/rollback,
listener activation/restoration/disablement, and probe/management isolation.
The management console still cannot expose the service-management API on a
service socket.

For a real unprivileged Debian LXC after installing a compatible release:

1. Configure management HTTPS and bootstrap an administrator locally using
   the Stage 3 runbook. Keep the updater readiness endpoint separate.
2. In Certificates & trust, import the CA bundle and a server keypair (issued
   for the actual DNS name/IP clients will use); create a custom trust
   profile pinned to the CA Vault version, then a server certificate profile
   pinned to the matching keypair and trust profile. Check TLS status.
3. Create an HTTPS listener on an unprivileged port with the server profile.
   Leave it disabled until network/firewall rules are understood; enabling
   opens a real TCP socket. Confirm desired/observed revisions and status.
4. Create a route to the planned Flux, choose the required action and use
   Preview route. For bearer authentication create a scoped client credential
   plus an allow policy. For mTLS associate a private client trust profile,
   enroll a client leaf certificate and add the service policy. Do not use
   management credentials on a service socket.
5. Confirm unauthorized requests are rejected. Actual dispatch to an
   unavailable/unimplemented Flux returns 503 even with authorized credentials.
   Check diagnostics, restart Conflux and verify enabled listeners restore;
   disable the listener and confirm socket closure.
6. Register an upstream with a narrow explicit destination CIDR list, check
   configuration and TLS. No reachability claim is made until a real
   authorized Flux performs a request in Stage 5. Register storage paths
   only after mounting them inside the LXC; no filesystem access is tested here.

CI runs on Linux systemd test environments, not the user's live LXC.
Real network/firewall/mount permissions and deployment acceptance remain
to be verified there. No new privileged bind capabilities are granted.
Stage 5 introduces actual HTTP forwarding, request/response streaming,
upstream error behavior and production-oriented traffic limits and metrics.
