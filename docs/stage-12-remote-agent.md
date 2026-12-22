# Stage 12P–12R — Remote agent identity and heartbeat

Schema 25 adds bounded agent certificate enrollment and durable last-observed
heartbeat metadata. Core and standalone deployments are unchanged by default.
This is the separate `conflux-agent` binary, not Stage 10's privileged,
locally provisioned `conflux-install-agent` software companion.

## 12P — native agent

Build with `go build ./cmd/conflux-agent` or make build. Go Foundation builds
Linux amd64 and arm64. The executable has no inbound socket, shell, command
runner, service executor, filesystem-sharing API, Vault access, or root
requirement; operational mode refuses root and non-Linux. It sends only a
versioned heartbeat, uses signal-driven shutdown, 10-second HTTP request
timeouts, and bounded exponential reconnect delay (up to 60 seconds).
Authorization failure or malformed protocol acknowledgement stops the agent.
The reference unit and environment example in deployments/remote-agent are
not installed by the existing Core installer. Signed agent distribution and
full native provisioning are deferred to Stage 12V–X.

## 12Q — explicitly provisioned native TLS

Core's separate agent listener is disabled unless all four settings are
supplied (flags or equivalent environment variables):

- CONFLUX_AGENT_LISTEN / -agent-listen: exact numeric unicast bind, explicit port
- CONFLUX_AGENT_TLS_CERT / -agent-tls-cert: Core server certificate chain PEM
- CONFLUX_AGENT_TLS_KEY / -agent-tls-key: private Core server key PEM
- CONFLUX_AGENT_CLIENT_CA / -agent-client-ca: dedicated private agent CA PEM

Provision a server certificate with a SAN matching the exact agent URL.
Provision each agent with a different client-auth leaf keypair using a
dedicated agent CA. Keep the CA signing key offline; existing service-client
credentials and browser sessions do not enroll agents. Only public certificate
chains are sent to management. Keys are read from private regular files;
operator-provisioned trusted parent directories and appropriate file ownership
are required. No automatic certificate authority or certificate issuance is
introduced.

Agent connections use direct TLS 1.3 with mandatory client certificate
verification, no TLS session resumption, no proxy headers, and no fallback.
Do not terminate this channel at an HTTP reverse proxy or expose it as a
management endpoint. Permit access only from authorized networks using the
host firewall. The bound endpoint and TLS material paths are added to Core's
existing protected destinations and excluded storage paths. The agent uses
explicit private server trust, standard hostname verification, no ambient
HTTP proxy or redirects. Only the heartbeat path is routed; management and
service endpoints are not served here.

1. Register an enabled remote node in the existing topology registry.
2. Obtain the local Core identity from GET /management/v1/topology/nodes.
3. Administrator POSTs to /management/v1/topology/nodes/{id}/agent-credentials
   with {node_revision, certificate_pem, expires_in_seconds}. This requires
   RemoteAgentWrite, recent human authentication, CSRF, a current node
   revision and the listener's configured client CA.
4. Give the agent its node ID, Core identity, exact HTTPS origin, server CA,
   client certificate chain and private key via the reference unit's env or
   equivalent CLI flags. Start the agent as its dedicated unprivileged account.

Credential lifetime is explicitly bounded (60 seconds–30 days, never beyond
the leaf expiry). One active credential per node revision; fingerprints cannot
be transferred or reused, even after revocation; 32 historical credentials
per node. A new leaf certificate is necessary for renewal or enrollment
after node metadata changes. Enrollment does not prove key possession until
a successful live mTLS heartbeat. Revocation via DELETE /management/v1/topology/nodes/{id}/agent-credentials/{fingerprint}
is audited and immediately blocks requests, including on an existing TLS
connection. Node disablement or revision change fences old credentials too.

## 12R — authenticated reporting

POST /agent/v1/heartbeat contains protocol, node_id, core_identity, version,
os, arch, features and capabilities. Core verifies the native TLS state,
certificate chain and current fingerprint binding on every request; Core
identity, node ID, node revision, expiry and enabled/revoked state are checked
in the same SQLite transaction as the observation. Agent certificates grant
only this heartbeat operation. The heartbeat schema accepts only Linux
amd64/arm64 and heartbeat-v1 in this batch; executable Flux capabilities
must be empty. Acknowledgements include exact identities, current node
revision and fixed 15-second interval. Request bodies, concurrent sockets,
concurrent handlers and durable writes are bounded (minimum 5 seconds per
credential). Server receipt time is authoritative; a 60-second age indicates
offline. An online state means a recent observation, not a socket or runtime
readiness guarantee. No client-reported clock is trusted.

GET /management/v1/topology/agents reports current enrollment/observation
status; GET /management/v1/topology/nodes/{id}/agent-credentials exposes
bounded metadata history, not keys or certificates. The node list includes
agent status; placement always rejects remote execution even for online
agents. Reports and credentials survive restart, but an enabled listener
requires a recent post-start observation for online status. Agent enablement,
CA and TLS certificate changes require Core restart. There is no remote
configuration delivery, agent-side service runtime, or automatic certificate
renewal in this batch. Stage 12S–U will establish the distributed operation
contract, supervised execution and failure reconciliation.
