# Stage 13S–13U — security hardening and production security review

Schema **26**. The native Debian 13 unprivileged Proxmox LXC arrangement, separate
Nginx proxy, independent updater, embedded default runtime and execution opt-ins
are unchanged. This is a code review and regression checkpoint, not a penetration
test or proof of production security.

## 13S — identity, authorization and secret boundaries

| Boundary | Review and control |
| --- | --- |
| Management HTTP | Local mode binds loopback; authenticated operations require verified HTTPS. Direct HTTPS wrapper now rejects plaintext even if miswired. Trusted-proxy mode accepts an exact immediate private peer, one HTTPS assertion and the configured Host; forwarding/original identity headers are removed before dispatch. No trust in a browser-supplied client IP. |
| Browser sessions | Secure HttpOnly SameSite Strict host cookie; hashed session tokens, session expiration, live user/role checks, reauthentication for sensitive transactions, bounded password concurrency and attempts. Reject ambiguous session cookies, CSRF proofs and Fetch Metadata, and Authorization on login. Existing same-origin CSRF checks are also enforced centrally on protected mutations. CLI requests without browser Fetch Metadata remain supported. |
| Machine / mTLS | Explicit scoped management read routes; machine tokens do not grant human sessions. Service listener identity, live policy, credential expiry/revocation and generation/revision checks remain in the dataplane/store. No forwarded certificate identity is trusted. |
| Vault | Key bytes remain outside SQLite in a service-owned 0700 directory; authenticated encrypted records, key fingerprints and grants remain checked. Keyring now rejects symlinked parent paths and opens an exact key through a verified directory descriptor with no following of leaf symlinks. Do not place keys in published storage, shared roots or ordinary backups. |
| Administrative operations | Store transactions recheck actor/revision/reauthentication for mutations, including updater requests, password/role and sensitive credentials. Local bootstrap/recovery is explicit. Existing durable security audit retention remains separate from transient event and trace rings. |
| Release, Git and software | Signed manifests and digest checks, independent updater transaction, scoped pinned Git and software credential grants and public-only HTTPS metadata/artifact transport; no automatic cross-origin forwarding of bearer credentials. External application installation remains separately provisioned. |

Do not reuse the private service account for unrelated programs. A process
already executing as Core's UID is within the local trust boundary; filesystem
protections cannot fully isolate against that process. Treat full recovery
bundles as secrets; separate access and encrypted off-host storage are required.
Key directory ancestors must be real paths, rather than symlink aliases; use
the canonical configured path on deployments with linked directories.

## 13T — network, filesystem, and process boundaries

- HTTP upstreams use a registered exact origin, no environment proxy, no
  automatic redirect, DNS answer filtering and numeric dial. TCP/UDP and
  Forward Proxy policy avoid wildcard service admission, restrict destinations
  and preserve protected listener fences. The global dial fence now denies
  IPv4-compatible IPv6, translated IPv6, Teredo, 6to4 and deprecated site-local
  addresses even if a broad CIDR is present; IPv4-mapped addresses are still
  normalized and checked as IPv4. Explicit ordinary private IPv4/IPv6 routes
  and opted-in loopback remain supported. Deployments using transition tunnels
  need native IP endpoints; ordinary dual-stack is unaffected.
- External storage roots are deployment-approved and exclude Core, updater,
  state, Vault, executable, TLS and other protected paths. Linux secure-open
  fences prevent symlinks, special files, traversal and nested mount escapes.
  Place operational backup directories outside service roots and retain local
  private ownership. The kernel and filesystem must support secure open and
  the relevant no-replacement operations.
- Core remains non-root. Workers and independent ingress use explicit child
  dispatch, inherited private descriptors or peer-credential-scoped Unix
  sockets, empty child environments and bounded request/connection budgets.
  They may share Core UID and are **not** arbitrary-code sandboxes. Agent
  connections use mTLS and scoped static grants, not unrestricted shell access.
- Updater root broker is restricted to root/Core UID on the local Unix socket;
  Core now also verifies the server's root UID using Linux peer credentials,
  before sending a request. Responses have bounded headers/body and a single
  JSON object (forward-compatible unknown fields tolerated); non-Linux clients
  fail closed. No HTTP/remote updater interface or root command forwarding
  added.
- Existing systemd NoNewPrivileges, ProtectSystem, ProtectHome, private
  state/runtime directories and umask are retained. Native CI now asserts
  effective user, process UID, NoNewPrivileges, ProtectSystem and umask for
  the running Core and updater. Existing unrelated-user socket rejection remains.
  More aggressive capability bounding, syscall filters, namespaces, device
  and address-family restrictions are candidates only; test each on the
  actual unprivileged LXC with storage mounts, workers, IPv6, TLS, updater
  stop/start/rollback and companion install. No additional restrictions are
  enabled in packaged units in this batch.

## 13U — dependency audit, regression and triage

The existing Go Foundation workflow adds a separate security-audit job:
a pinned Go vulnerability scanner (symbol-level source scan) and the npm
production-lockfile audit. Both raw JSON reports and the Actions summary
are retained for review. Scanner/install/network errors are CI failures;
actual advisory findings are **report-only for baseline establishment**,
with an explicit Actions warning. Before release, owners must triage reachable
findings, toolchain and dependency versions, upgrade and rerun both workflows;
document any accepted residual risk, compensating controls and review deadline.
Stage 13X makes signed release packaging fail closed on incomplete scans or any reported advisory; developer CI retains its report-only discovery behavior. No automatic dependency changes, no npm audit fix, and no weakening of
signature, transport or revision controls. Audit sources:
[Go vulnerability management](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck)
and [npm audit](https://docs.npmjs.com/cli/commands/npm-audit/).
A clean scan is not proof of security (static reachability can miss dynamic
calls and vulnerability databases only cover known advisories).

Regression coverage: ambiguous cookie, CSRF and Fetch Metadata; incompatible
proxy identity assertions and direct plaintext; keyring symlink/permissions;
IPv6 transition/metadata fence, ordinary private and loopback compatibility;
wrong updater socket peer, bounded and unambiguous JSON; effective native
service privilege separation; audit-format and failure handling. Existing
auth/mTLS, revoked identity, route and storage, software, updater, worker,
agent and revision regressions remain required.

## Threat model and outstanding production acceptance

Trusted: native host administrator, signing authority, local service account,
root-owned deployment config and declared reverse proxy. Untrusted: remote
clients and request data, upstream responses and metadata, DNS answers,
external artifacts until verified, stale or revoked identities and managed
content paths. Protect the SQLite database, Vault keys, signing key and release
chain, runtime authority, content access scopes and service availability.
Authorization is fail-closed; request limits and redacted telemetry reduce,
but cannot eliminate, exhaustion and side channels. Network firewall and
proxy TLS/key protection remain operator responsibilities. A compromised
signing authority, host administrator, kernel or Core account is outside the
software-only isolation guarantee. Avoid publishing administrative ports and
do not share Core's account with potentially untrusted workloads.

Target LXC acceptance remains required: network exposure and proxy assertions;
effective systemd restrictions; peer credentials and access to root broker;
worker/agent shutdown and revocation; protected external storage with mounts;
TLS/mTLS renewal; full backup and restore drill; signed update and rollback;
stress tests under mixed load. See [Stage 13V–13X acceptance](stage-13-acceptance.md) for the consolidated UI, mixed-load and recovery fixtures, release gate and remaining target-host checks.
