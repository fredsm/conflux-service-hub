# Stage 5D–5F — functional HTTP Proxy

Schema 11 remains unchanged. The HTTP Proxy (http-proxy) capability is
available through the embedded runtime. API Relay (api-relay) remains
configuration-only until 5G. A service listener and client authorization
are still mandatory; no anonymous service ingress, forward proxy, CONNECT,
WebSocket upgrade, or new listener is introduced.

## Configure the first proxy

Register an upstream with an explicit CIDR allowlist, using HTTPS with
verified trust (optional upstream client certificate) or explicitly
permitted plain HTTP. Create a draft using the existing protected Flux API:

    {
      "definition": {
        "apiVersion": "conflux/v1alpha1",
        "id": "maps-proxy",
        "name": "Maps proxy",
        "type": "http-proxy",
        "runtime": "embedded",
        "enabled": true,
        "resourceRefs": ["maps-origin"],
        "settings": {
          "upstream_id": "maps-origin",
          "methods": ["GET", "HEAD"],
          "path_mode": "strip-prefix",
          "query_mode": "allowlist",
          "query_allowlist": ["style"]
        }
      },
      "base_revision": 0,
      "expected_token": ""
    }

PUT /management/v1/flux-drafts/maps-proxy, then POST its token to
/validate and /activate. Validation is configuration-only and does not
dial. Create a service HTTPS listener (or use one already configured),
a route with path_prefix=/maps targeting maps-proxy and action=read, and
a client credential and allow policy scoped to flux:maps-proxy/read.
The management UI can read and preserve typed settings; dedicated
configuration forms are Stage 5N. A valid proxy draft now reports
valid=true and activatable=true, while API Relay and credential-dependent
HTTP drafts are not activatable.

## 5D — shared HTTP forwarding engine

The core registers the proxy factory before restoring durable Fluxes
and constructs the single existing service manager before restoration.
No socket is opened until the manager runs. The executor supplies the
exact running revision lease; the service admission gate supplies the
actual matched route. The adapter calls only a revision-scoped outbound
function, constructing an origin-form request. The registered origin and
verified TLS/egress transport are resolved in one transaction together
with the enabled desired Flux revision, declared resource and method.
The user's Host, URL authority, credentials and spoofed forwarding
headers cannot select a destination. No redirect following, environment
proxy, automatic retries or cross-request transport cache is added.
The actual management/probe binds and enabled service binds are excluded
from egress; a wildcard service bind conservatively reserves its port.

A normal upstream status (including 4xx/5xx) is forwarded as-is. Connection,
TLS, egress and other pre-response transport failures return sanitized
502; timeout before response results in 504. Unavailable dispatch returns
503 and concurrency overflow returns 429. The proxy does not disclose
raw transport errors or credentials.

## 5E — path and query mapping

| Mode | Client path (route /maps) | Upstream path |
|---|---|---|
| preserve | /maps/nc.pmtiles | /maps/nc.pmtiles |
| strip-prefix | /maps/nc.pmtiles | /nc.pmtiles |
| replace-prefix (/data) | /maps/nc.pmtiles | /data/nc.pmtiles |
| fixed (/route) | /maps/nc.pmtiles | /route |

An exact strip-prefix match maps to /; replace-prefix maps to its configured
base path. A single trailing slash is permitted in a request path and retained
where mapping permits, including route preview. Configured route prefixes
remain canonical. Encoded paths, dot segments, double slash, opaque or absolute
requests and malformed forms remain rejected rather than normalized into
another resource. Query modes: preserve, none, allowlist. Valid query encoding,
order and duplicates are preserved; malformed escapes, controls, semicolon
separators and oversized queries are rejected. A query can never alter the
destination origin.

Conservative standard representation and conditional/range headers are
forwarded by default; explicit header allowlists can narrow or extend ordinary
headers. Connection-nominated and hop-by-hop headers, framing headers, gateway
identity, cookies and authorization are removed. A sanitized upstream Host is
set by the transport. Content encoding must not silently disappear when the
payload is encoded; partial responses require Content-Range. Client response
caching is disabled by default. Only canonical origin-relative Location
headers under preserve mode are delivered; absolute redirects and mapping
rewrites, configurable trust forwarding and detailed header rules are
subsequent Stage 5I work.

## 5F — runtime and limits

The HTTP Proxy is an independently configured Flux; it uses the shared
listener and executor, not a new server or worker. Start/stop/restore and
revision rollback use the established lifecycle path. Disabling an existing
proxy remains possible even if its upstream is currently unavailable.
Unsupported runtime, policies, pipelines and credential delivery fail closed.

The existing 1 MiB ingress cap and fixed listener/transport deadlines
remain. Requests are bounded and buffered before network IO so oversized,
malformed or incomplete requests do not reach the upstream. An individual
Flux can configure a smaller request limit; this checkpoint caps request
bodies at 1 MiB and response bodies at 64 MiB. Responses copy incrementally
with bounded memory; known oversized responses are rejected before sending
status, and errors/truncation after headers abort the response. HEAD and
bodyless statuses do not send a body. Per-Flux simultaneous forwarding
requests are bounded by the configured max_concurrent_requests. A shorter
configured total duration is respected, capped at the existing 30 seconds
for outbound operations. Configurable connect/header/idle timeouts, larger
uploads, explicit stream flushing/SSE, process-wide resource improvements
and streaming lifecycle behavior follow in 5J–5L. No upstream credentials
are injected until 5H.

Verification includes pure mapping/forwarding tests, real HTTPS service
listener and upstream integration, native binary activation and response
delivery, scoped authorization, resource edits and loop protection, and
restoration after signed update rollback. Real LXC acceptance remains
separate from CI.
