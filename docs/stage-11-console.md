# Stage 11V–11X — Network management, native deployment and acceptance

Schema **19** remains unchanged. Stage 11 implementation is complete after
this checkpoint; green CI and real Debian 13 LXC acceptance remain separate
verification gates.

## 11V — Management console

Open **Connectivity → Network services** to manage fixed TCP/UDP endpoints,
destination policies (global allowlists, DNS suffixes, port ranges, explicit
denies and correlated routes), and exclusive network listeners. Network
listeners are also available under Listeners. Administrators manage
connectivity definitions; operators can read the registry and create
revisioned Flux drafts; security administrators retain the existing client,
certificate and access-policy permissions. Every write uses the existing
authenticated management API, CSRF protection and optimistic revision
or draft-token checks. A save does not resolve DNS, dial a destination,
approve a bind, or grant a credential.

Create TCP Proxy, UDP Relay or HTTP Forward Proxy drafts from Network
services, Fluxes or Flux library. The editor derives resource references
from selected matching listener, policy and endpoint IDs; protocol-specific
fields are serialized without unrelated settings. Network Flux runtime is
always embedded. Network activation validation reports configuration
validity, observed dependency revisions and runtime availability; it is not
a live network probe. An enabled Forward Proxy requires server certificate,
custom-only client trust, enrolled client certificate and scoped access
policy. Security → Clients → Certificates offers an exact network scope
enrollment form; Security → Access policies offers explicit network method
selectors. Existing general certificate and policy forms remain available.

The Network services page samples redacted runtime diagnostics, budgets,
security counters, listener ownership and revision status. Source table
records themselves are never exposed. Fixed caps remain trusted Core
defaults, not editable per-source blacklist or firewall rules.

## 11W — Native Debian 13 / Proxmox LXC

On an existing installation, edit the existing root-owned
`/etc/conflux/conflux.env` with the desired exact, nonprivileged bind
addresses (examples below are loopback-only):

```ini
CONFLUX_TCP_BINDS=127.0.0.1:19001
CONFLUX_UDP_BINDS=127.0.0.1:19002
CONFLUX_FORWARD_PROXY_BINDS=127.0.0.1:19003
# Optional, applies to TCP-family ingress only:
# CONFLUX_ENABLE_INDEPENDENT_INGRESS=true
```

Each list accepts up to 16 concrete canonical IP:port values separated by
commas; use brackets for IPv6. No wildcard, privileged or management/readiness
binds. Entries are denied by default. Choose addresses actually assigned
to the LXC, and restrict source CIDRs to expected clients. The shipped
template documents the optional environment variables; it does not enable
them. Existing installations and signed self-updates do not overwrite
the local environment or change service privileges. The administrator
restarts `conflux.service` to apply local deployment approval; the independent
Update Manager continues to handle signed Core releases separately.

The LXC remains unprivileged and Core runs as the existing service identity.
TCP Proxy, UDP Relay and Forward Proxy are explicit listeners, not transparent
interception, NAT, TUN/TAP, a router or a firewall. No new service units,
capabilities, root execution, container devices, companion binaries or
Nginx service changes are required. The separate Nginx reverse proxy can
continue serving the management HTTPS entry point; it does not authorize
these network sockets or transport an ordinary HTTP reverse-proxy request
as an arbitrary network tunnel. Clients connect to the permitted network
listener addresses. Any optional external L4 forwarding/firewall and
anti-spoofing controls remain deployment-owned.

### Configuration sequence

1. Plan the exact listener IP:port and eligible client source CIDRs. Provision
   required Vault CA/keypair and certificate/trust profiles using existing
   controls. Forward Proxy always needs mTLS.
2. Register fixed endpoint (TCP/UDP only) and a destination policy. Use
   explicit destination hosts/ports/CIDRs; deny precedence and correlated
   routes restrict every numeric peer. Loopback is explicitly opt-in.
3. Register a disabled network listener with the exclusive future Flux ID.
   Configure the exact deployment bind and restart Core; enable the listener.
4. Save and validate a protocol-specific Flux draft using the matching ID,
   listener and destination policy (and fixed endpoint for TCP/UDP). Enable
   and activate when ready. A running listener requires both enabled
   revisions and available deployment/TLS material.
5. For mTLS TCP, enroll the client and grant `flux:<id>/connect` with explicit
   `TCP_CONNECT`. For forward HTTP grant `flux:<id>/invoke` and selected
   HTTP methods. CONNECT and SOCKS5 require `flux:<id>/connect` with explicit
   `PROXY_CONNECT` and `SOCKS5_CONNECT` respectively, as well as the
   corresponding Flux toggles. SOCKS5 is TLS ALPN only; not plaintext SOCKS.
6. Check desired versus observed revision and owner, then test actual
   authorized client traffic from the intended network. Disable the Flux or
   listener to retire sessions. To withdraw bind approval, disable dependent
   services and remove the local environment value before restart.

## 11X — Verification

Go Foundation adds network form serialization and browser smoke coverage to
the existing full Go tests, vet, asset verification and amd64/arm64 builds.
Native Deployment retains the existing systemd installation, signed
upgrade/rollback and backwards-compatible schema matrix and adds a dedicated
unprivileged Linux native network job. The new fixture provisions a real
management client, importable private CA and public client certificate,
drafts, destination policies and exact approvals in an isolated temporary
database. It checks refusal without deployment approval, approved TCP and
UDP echo, mTLS HTTP proxy, CONNECT and TLS SOCKS5, unauthorized and protected
destination denial, observed ownership, redacted resource diagnostics,
restart restoration and retirement. Existing Go tests cover security policy,
owner death, source limits and UDP amplification.

For actual LXC acceptance, make a database backup and use the normal
signed release update path. Confirm management sign-in and Update Manager;
verify preexisting gateway, CDN/file services and worker behavior. Exercise
approved TCP, UDP and mTLS proxy listeners from test clients, verify denied
source/destination/credential cases, inspect budgets and recovery, disable
the test services and remove unused local approvals. Do not expose a public
forward proxy or unrestricted endpoint. CI lab verification is not a test
of the user's real firewall, Nginx, LXC kernel or network conditions.

Stage 12 follows after both workflows and deployment acceptance as applicable:
Blueprints, Git reconciliation, topology and remote agents.
