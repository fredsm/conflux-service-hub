# Stage 4J–4L — Live service listeners and route admission

## 4J — Listener lifecycle

The production process now starts a separate service-plane manager after the
management and updater-probe sockets have been reserved. The existing
connectivity API describes desired state; listeners open only when explicitly
enabled. Existing definitions (including legacy schema-10 records) default
to disabled. No automatic exposure occurs after upgrade.

Example: PUT /management/v1/connectivity/maps-edge

    {"expected_revision":0,"definition":{"id":"maps-edge","name":"Maps listener","kind":"listener","listener":{"address":"127.0.0.1:9443","protocol":"https","certificate_profile_id":"edge-cert","enabled":true}}}

An enabled HTTPS listener requires an existing validated server certificate
profile. It may reference a custom client trust profile to require mTLS.
An enabled plain HTTP listener can only bind loopback and rejects requests
with HTTPS required (426); plaintext client credentials are not permitted.

A maximum of 32 enabled service listeners and 64 connections per listener
bound resources. Each listener has its own HTTP server with bounded TLS
handshake/header, read, write and idle timeouts. HTTP/1.1 only at this stage.
Management and readiness handlers remain exclusively on their own sockets.
The manager prevents overlapping management/probe bindings, including
wildcards, using the actual configured TCP addresses. Bind failures are
isolated and retried; they do not make management or updater readiness fail.

GET /management/v1/connectivity/{id}/runtime-status returns protected
metadata: desired enabled state and revision, actual observed revision,
address, protocol, stable state and code (disabled, pending, running,
failed, stopped). A configured but failed listener has no observed running
revision. No TLS secrets or raw bind error are returned. The existing event
journal captures lifecycle transitions.

## 4K — Route and authorization

The service listener parses canonical origin-form paths and Host, rejects
ambiguous or encoded path forms, and blocks management/internal/readiness/UI
namespaces. HTTPS host must equal the negotiated SNI and an explicitly
declared certificate profile name; without SNI only a declared IP identity
is accepted. Exact-host routes precede wildcard routes and the longest
segment-prefix in the selected class wins. There is no default handler.
Read routes admit only GET/HEAD/OPTIONS; write routes admit only mutation
methods; invoke routes are separately scoped and can use supported methods
subject to policy. The route determines the required flux:<id> scope/action.

Server-authenticated TLS requires a client bearer credential; an mTLS
listener requires an enrolled certificate identity and rejects mixed bearer
authentication. No browser management cookie or forwarded identity header
is trusted. Credential scope and enabled policies are enforced on each
request; deny wins. The route, listener generation, authorization and
desired Flux revision are resolved in one SQLite admission transaction.
Gateway credential and spoofable forwarding/identity headers are stripped
before dispatch. The handler receives the authenticated principal in context.

Only an exact, running revision of an HTTP-capable registered Flux can
receive the request. The executor holds an in-flight request lease while
the handler runs; stop/replacement waits with a bounded context instead of
stopping an instance that is handling a request. No planned service
capability is marked available by these changes. Missing, stopped, failed,
or non-HTTP targets return 503; HTTP forwarding and transforming relays
are implemented in later stages.

## 4L — Reconciliation, secure replacement and outbound integration

On startup the manager restores enabled desired listeners. Management
mutations wake the reconciler; a two-second periodic sweep covers direct
store changes, materials becoming unavailable and certificate expiry.
Generation identities include listener/profile revisions and pinned Vault
dependency metadata. Changes to unrelated routes do not require a socket
restart. Each new TLS handshake and subsequent request rechecks current
generation and material validity: a stale socket cannot admit work while
waiting for the next sweep. Routes and policy/revocation are live.

Security-relevant generation changes (including Vault metadata revisions)
close the obsolete socket and its connections before rebinding. Invalid
material or deleted/disabled listeners close rather than fall back to stale
TLS. This deliberately favors fail-closed behavior over seamless rotations.
Already admitted work may be interrupted when a listener is replaced.
Normal process shutdown drains service servers with the shared bounded
shutdown deadline, then closes lingering connections. Management and
database shutdown follow the service plane.

The manager also exposes a trusted in-process DoUpstream entry point:
construct a fresh origin/egress-restricted client per admitted outbound
operation using all actual management/probe binds, reject reserved
destinations, and close idle sockets when a streamed response body is closed.
There is no long-lived stale upstream pool at this checkpoint. The future
proxy adapter must resolve and authorize a Flux's registered upstream
references; the service manager does not itself perform forwarding for an
arbitrary inbound route. Current TLS/route admission intentionally uses
live transactional checks rather than traffic-path caching. Optimize
performance and streaming limits once the actual proxy Flux is introduced.

Schema 11 marks compatibility with explicit activation. Upgrading schema 10
preserves configuration, security and Vault records. Older updaters/binaries
must not interpret the new schema.

CI covers actual listener TLS/mTLS connections, route precedence, safe
revision dispatch, bearer and certificate access, live route edits and
revocation, reserved/occupied binds, disable/re-enable, restart recovery,
lease draining, and a native production binary listener smoke test across
install/upgrade/rollback. Real application data handlers, general protocol
upgrades, live TLS hot-swap without reconnecting, throughput tuning, and
the connectivity console are future work.

**Stage 4M–4O follow-up:** [connectivity console and diagnostics](stage-4-console.md) adds protected operational status, bounded process counters, UI configuration and certificate enrollment, route preview and offline upstream validation.
