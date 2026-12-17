# Stage 5G–5I — API Relay, upstream authentication and HTTP security

## 5G — API Relay
The embedded API Relay is an active library capability. It uses the same revision-scoped HTTP forwarding engine as HTTP Proxy. It requires explicitly configured methods, defaults to a fixed registered upstream path, drops query parameters by default, and forwards only ordinary content-negotiation and representation headers by default. Optional path/query mapping and explicit header allowlists use the same validated contract as HTTP Proxy. No automatic JSON transformation or pipeline execution is introduced.

Example settings (declare the matching upstream resource and secret reference on the Flux):

```json
{
  "upstream_id": "routing-api",
  "methods": ["POST"],
  "upstream_path": "/route",
  "auth_mode": "bearer",
  "auth_ref": "vault://routing-token"
}
```

## 5H — Upstream authentication
- `none`: no injected credential. The upstream may use explicitly permitted plain HTTP.
- `basic`: a granted `username-password` Vault record (JSON object with username and password).
- `bearer`: a granted `api-token` or `api-key` Vault record (JSON string containing a bearer token).
- `api-key`: a granted `api-key` or `api-token` Vault record (JSON string), with `auth_header` set to a dedicated header such as `X-API-Key`, `Api-Key`, `X-Auth-Token`, or a permitted custom X-header.

Authentication requires verified HTTPS, including normal upstream trust profiles and optional client mTLS. Grant, enabled state, expiry, exact desired Flux revision, method, upstream resource, TLS configuration and origin are resolved in the same transaction. Only a one-request scoped transport receives the credential; neither the adapter nor the management response receives it. No automatic redirects or gateway-level credential replay. Rotation and revocation affect newly prepared requests; already admitted and prepared requests may finish. A disabled typed HTTP Flux can be stopped even after grant revocation, and re-enabling requires live validation. The upstream itself must be trusted not to disclose its received credential in a response body or logs.

## 5I — HTTP gateway security
- Mandatory stripping of connection-nominated headers, hop-by-hop fields, client authorization, cookies, forwarding/identity spoofing headers, framing fields, and the selected upstream credential header. Explicit header allowlists cannot override these restrictions.
- Actual upstream authority comes only from the registered origin; no inbound Host override.
- Reject protocol upgrades, ambiguous framing and request trailers. HTTP method allowlists, canonical paths, query validation, TLS admission, egress restrictions and protected listener loop prevention remain in effect.
- Default `forwarded_headers: false`. Opt-in sends server-derived X-Forwarded-For (actual connection peer), X-Forwarded-Proto, X-Forwarded-Host and X-Forwarded-Prefix; never accepts caller-supplied forwarding metadata.
- `location_mode: "safe-relative"` (default) permits canonical origin-relative redirects inside the admitted route in preserve mode. `"strip"` removes Location. `"rewrite"` maps same-origin absolute or origin-relative targets back into the admitted route if the inverse mapping is safe, applying the query policy. External authorities, reserved paths and ambiguous mappings are dropped. The gateway never follows redirects.
- Responses remain no-store; credentials, cookies and authentication challenges are not forwarded.

## Verification
Go regression tests cover relay dispatch, fixed mapping, method admission, header spoofing, redirect boundaries, credential formatting, TLS-only credential dependencies, live Vault resolution and rotation/revocation. Native deployment smoke checks verify both capabilities are registered and management draft validation/activation works without contacting upstreams. The native smoke also exercises real HTTP Proxy and fixed-path API Relay forwarding through an admitted listener.

Schema remains 11. At this checkpoint, Stage 5D–F's temporary 1 MiB request buffer, 64 MiB response limit and 30-second request lifetime cap remained. These are superseded by the opt-in streaming and configurable deadlines described in [5J–5L](stage-5-streaming.md). No release tag, installer changes or automatic deployment are part of this checkpoint.
