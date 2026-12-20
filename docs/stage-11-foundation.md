# Stage 11A–11C — Network service configuration foundation

Schema **18** introduces new closed configuration contracts. This checkpoint
does not create any new service socket, resolve DNS, dial a destination, or
activate a network Flux. Existing HTTP(S), file, software, worker and
independent ingress execution remain unchanged.

## 11A — Capability contracts

The catalog contains TCP Proxy (`tcp-proxy`), UDP Relay (`udp-proxy`) and
HTTP Forward Proxy (`http-forward-proxy`), all unavailable. Network settings
use the existing Flux draft API; the placement is embedded only.
The stream/datagram dispatch interfaces are optional, not implementations.
No change to existing HTTP dispatch, worker IPC, TLS or Vault permissions.

## 11B — Registry and compatibility

Use the existing administrator-only connectivity API, expected revisions,
transactional graph checks and durable audit. Schema 18 is a compatibility
marker: it adds no traffic tables and does not rewrite existing records.
The new JSON kinds cannot be safely decoded by older schema-17 executables.
Use the matching schema-18-capable updater and normal migration preview,
backup and downgrade protection. Existing records and sessions are retained.

Example PUT /management/v1/connectivity/target:

```json
{"definition":{"id":"target","name":"Internal service","kind":"network-endpoint","network_endpoint":{"protocol":"tcp","host":"192.0.2.10","port":9000}},"expected_revision":0}
```

A Network Endpoint is an exact canonical host and nonzero port; protocol is
tcp or udp. TCP may set tls=true and reference existing trust and optional
client certificate profiles. UDP cannot specify TLS. An endpoint alone is
not permission to dial.

Example PUT /management/v1/connectivity/target-policy:

```json
{"definition":{"id":"target-policy","name":"Target allowlist","kind":"destination-policy","destination_policy":{"allowed_hosts":["192.0.2.10"],"allowed_cidrs":["192.0.2.10/32"],"allowed_ports":[9000]}},"expected_revision":0}
```

All three allowlists are mandatory and bounded; host and port must match
exactly. Literal addresses must also fit the allowed CIDRs. A hostname is
only metadata-valid until every DNS result and protected address is checked
by the future secure transport. Loopback requires explicit permission.
No wildcard DNS matches, CIDR /0, or port ranges are supported in this initial
contract. Later checkpoints expand destination policy and implement actual
authorization and deny enforcement.

## 11C — Listener and draft validation

Example PUT /management/v1/connectivity/tcp-edge:

```json
{"definition":{"id":"tcp-edge","name":"TCP edge","kind":"listener","listener":{"address":"127.0.0.1:19000","protocol":"tcp","network":{"flux_id":"tcp-example","source_cidrs":["127.0.0.1/32"]}}},"expected_revision":0}
```

New network listener protocols: tcp, udp and forward-proxy. They are disabled
only, specify a concrete literal IP and nonprivileged port, and have an
exclusive prospective Flux ID. Source CIDRs are mandatory network admission
restrictions, not proof of machine identity. A forward-proxy listener also
requires a server certificate profile. UDP cannot carry TLS profiles.
TCP and UDP have separate bind namespaces; TCP conflicts with HTTP, HTTPS
and other TCP-based service listeners. Actual protected management,
readiness and reserved bind addresses remain fenced. The deployment-owned
exact bind approval helper is pure configuration checking; no environment
opt-in or OS bind is introduced until runtime checkpoints. No HTTP route
may target a network listener. Existing HTTP/HTTPS route behavior stays
unchanged.

Example PUT /management/v1/flux-drafts/tcp-example:

```json
{
  "definition":{
    "apiVersion":"conflux/v1alpha1","id":"tcp-example","name":"TCP example",
    "type":"tcp-proxy","runtime":"embedded","enabled":true,
    "resourceRefs":["tcp-edge","target","target-policy"],
    "settings":{
      "listener_id":"tcp-edge","endpoint_id":"target","destination_policy_id":"target-policy",
      "tls_mode":"plain","connect_timeout_seconds":5,"idle_seconds":30,
      "max_duration_seconds":300,"max_sessions":4,"max_bytes_per_session":1048576
    }
  },
  "base_revision":0,"expected_token":""
}
```

TCP modes: plain, passthrough, terminate, originate and bridge. Inbound and
outbound profile presence must agree with the selected mode; passthrough
does not terminate TLS. UDP uses the same required limits but replaces
connect_timeout_seconds and tls_mode with max_datagram_bytes and
max_packets_per_second. Forward Proxy uses an exclusive forward-proxy
listener, destination policy, connect timeout and optional allow_connect,
not a fixed endpoint. These are limits and settings, not runtime claims.

Drafts require exactly the declared resource references. Unknown, duplicate
and null settings, unsupported placements, secret references and pipelines
are rejected. Validation returns configuration_valid and dependency
revision metadata, but valid=false, activatable=false,
execution_available=false, network_tested=false. A stale or incompatible
resource is rejected on repeated validation. Desired-state writes and
runtime factory registration independently deny network Flux execution.
The existing console cannot convert new listeners into HTTP listeners;
typed network forms are deferred to 11V. Use the protected API for drafts.

## Verification and next gates

Tests cover protocol validation, TCP/UDP namespace conflicts, HTTP route
separation, bind approval, exact endpoint and policy admission, typed
settings, unsupported execution, migration, preserved sessions and Fluxes,
draft dependencies, and desired-state refusal. Both Foundation and Native
Deployment CI are required. No LXC deployment or new runtime is claimed.

- 11D–11F: secure TCP destination transport, bidirectional stream and TLS.
- 11G–11I: UDP datagram relay and bounded session manager.
- 11J–11L: authenticated Forward Proxy and CONNECT.
- 11M–11O: advanced routing and destination policies; optional SOCKS5.
- 11P–11R: independent TCP ingress and resource/connection management.
- 11S–11U: security, resilience and diagnostics.
- 11V–11X: typed console, native integration and acceptance.


**11D–11F follow-up:** [Embedded TCP Proxy](stage-11-tcp.md) enables TCP only after deployment opt-in. This document describes the earlier configuration-only checkpoint; UDP and Forward Proxy remain configuration-only.
