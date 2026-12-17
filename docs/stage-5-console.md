# Stage 5M–5O — HTTP activity, console and acceptance

Stage 5 is implemented on schema 11. Both HTTP Proxy (`http-proxy`) and API Relay (`api-relay`) retain the same Stage 4 listener, authorization, revision-pinned upstream, TLS/mTLS and egress controls. The independent updater and shared startup configuration are unchanged.

## 5M — HTTP observability

`GET /management/v1/fluxes/{id}/http-metrics` requires the existing Flux read permission. It reports the desired revision and the runtime's observed revision, state, availability, sample time and counters when an HTTP adapter is available. A missing Flux returns 404; a non-HTTP Flux returns 400. The service listener does not expose this management endpoint.

Counters are process-local, fixed-size, atomic and attached to the observed adapter instance. They reset on replacement or restart, not on UI refresh. Samples of different counters are independently read and may briefly differ during concurrent traffic:

- Requests admitted to the HTTP adapter, active and peak leased transfer slots.
- Completed, rejected (local gateway response) and aborted transfers; busy, timeouts, request/response size limits and upstream failures.
- Request body bytes consumed by the gateway (including overflow detection) and response body bytes written to the client writer; local gateway error bodies are not counted.
- Forwarded response status classes (2xx–5xx), including responses subsequently aborted; accumulated request duration in milliseconds.

Admission failures before dispatch belong to the listener/security layer, not these adapter counters. No request history, credential values, URLs, identities, payloads or raw errors are retained. There is no durable time series or billing-grade accounting in this stage.

## 5N — Management console

In **Connectivity**, create a suitable HTTP(S) upstream resource and its egress and TLS settings first. For secret-based upstream authentication, create and grant a Vault reference separately. In **Fluxes**, create or edit an HTTP Proxy or API Relay draft. The typed form provides upstream selection, allowed methods, path and query mapping, request/response header allowlists, upstream authentication reference, redirect and forwarded header policy, streaming and bounded timeouts, concurrency and body limits. It constructs the resource/secret references and embedded runtime configuration automatically. It never retrieves secret values. The existing server-side validation and activation path remains authoritative.

HTTP Proxy defaults to preserving paths and queries; the relay editor suggests POST and fixed-path mapping with no forwarded queries. Streaming is opt-in. Save a draft, validate and explicitly activate, then create or enable the corresponding authorized listener route. Draft edits do not apply to live traffic before activation.

Use **HTTP activity** on an HTTP Flux row to inspect observed counters; the open dialog refreshes every five seconds and reports when desired and observed revisions differ. Read-only roles retain read-only access. Existing non-HTTP Flux draft editing remains available.

## 5O — Acceptance gates

Run both established GitHub CI workflows on the final Stage 5 commit. The Go tests cover bounded forwarding, mapping, authentication, cancellation, streaming, revision-scoped metrics and management permission boundaries. The browser smoke test exercises the typed draft editor, validation/activation, activity display and viewer restrictions. Native integration exercises the real HTTPS listener, secured proxy and relay routes, large-body integrity, metrics and reserved management paths, plus the established signed update/rollback and trusted-proxy deployment checks.

For real Debian 13 LXC acceptance (separate from CI):

1. Use the existing signed-release update procedure when a Stage 5 package is published. Confirm both processes use the same database and management readiness persists.
2. Register an approved upstream and enable an authorized listener/route for a proxy and relay; validate path/query/header mapping, client admission and Vault-backed upstream credentials if configured.
3. Send buffered and streaming requests, verify byte integrity, and exercise size limits, cancellation, idle deadlines and concurrency limits.
4. Inspect HTTP activity, ensure only metadata is visible, and confirm counters reset when the observed revision is replaced.
5. Check management TLS/trusted proxy, updater availability and existing Flux/configuration functions remain intact.

No new release is published by this checkpoint. Processing pipelines and cryptographic transformations belong to Stage 6; caching, storage, advanced proxying, WebSocket and CONNECT tunneling are outside this stage.
