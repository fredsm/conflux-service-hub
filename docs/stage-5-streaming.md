# Stage 5J–5L — bounded HTTP streaming, timeouts and cancellation

Both embedded HTTP Proxy and API Relay use the same engine. The settings
introduced in Stage 5A–5C now drive execution; no migration is required
(schema 11). Listener, route, identity, Vault, origin/TLS and egress checks
remain unchanged.

## 5J — request and response streaming

```json
{
  "upstream_id": "files-origin",
  "methods": ["GET", "HEAD", "POST"],
  "streaming": true,
  "max_request_bytes": 1073741824,
  "max_response_bytes": 1073741824,
  "connect_timeout_seconds": 5,
  "response_header_timeout_seconds": 15,
  "request_idle_seconds": 30,
  "response_idle_seconds": 60,
  "max_duration_seconds": 1800,
  "max_concurrent_requests": 8
}
```

Streaming is opt-in, equally available to a fixed-path relay. Known-length
and HTTP/1.1 chunked uploads stream with backpressure; no whole-payload
allocation or persistent temporary file is introduced. The standard Go
transport owns chunked wire framing. Outbound request headers are still
sanitized, and trailers and upgrades are not relayed. A response uses
bounded 32 KiB copy buffers and flushes headers and chunks promptly in
streaming mode. Binary bodies, range responses, ordinary chunked responses,
and server-sent events work without payload transformation. SSE heartbeats
must arrive within the configured response idle budget.

The default setting remains `streaming: false`: preflight buffer at most
1 MiB for an upload, incrementally copy at most 64 MiB for a response, and
reject a malformed or oversized request before initiating outbound traffic.
A streaming Flux may use the full validated configurable limits instead.
The default configured limits remain 1 MiB request and 64 MiB response;
explicitly increase them for large objects. The service listeners remain
HTTP/1.1; transparent WebSocket, CONNECT, bidirectional duplex tunnels,
and request/response transformation are outside this checkpoint.

## 5K — resource budgets and deadlines

| Setting | Default | Enforcement |
| --- | ---: | --- |
| max_request_bytes | 1 MiB | Known over-limit length rejected before dialing; unknown length checked incrementally |
| max_response_bytes | 64 MiB | Known oversized response rejected before headers; unknown length checked during copying |
| connect_timeout_seconds | 5 | DNS and all approved IP dial attempts share a budget; TLS handshake has an independent equal budget |
| response_header_timeout_seconds | 15 | Upstream response headers after request transmission |
| request_idle_seconds | 30 | Client body reads and upstream upload progress; resets when bytes are read |
| response_idle_seconds | 60 | Each upstream body read and downstream write/flush |
| max_duration_seconds | 300 | Absolute deadline from HTTP adapter admission through upload/download |
| max_concurrent_requests | 16 | Per-Flux simultaneous leased forwarding operations; saturation returns HTTP 429 |

The byte limits accept 1 byte to 1 TiB, duration 1 to 86400 seconds, idle
1 to 600 seconds, connect 1 to 60 seconds, response headers 1 to 300
seconds, and concurrency 1 to 64, subject to configured streaming mode.
The listener retains its existing connection bound and header/handshake
protection. The HTTP engine replaces its initial absolute socket deadlines
with validated per-operation deadlines after route admission. Other
HTTP-capable adapters without their own validated body limits retain the
historical 1 MiB ingress restriction; management and readiness servers are
unchanged.

## 5L — failure, cancellation and cleanup

- Known oversized request: 413; invalid/truncated request: 400; stalled
  request upload: 408. Known oversized upstream response: 502; upstream
  connection/header timeout: 504. Once response headers are sent, a
  limit/timeout/truncation aborts the transfer instead of pretending success
  or appending JSON to the stream. Rejections flush a length-framed HTTP
  error and close the connection without draining an oversized request. A
  client that keeps sending an unwanted body may observe TCP reset/broken
  pipe rather than the HTTP status.
- A streaming upload can already have sent a valid prefix upstream when an
  unknown-length overflow, cancellation or malformed framing is discovered.
  CONFLUX aborts the upload; it cannot roll back side effects at the origin.
  Use buffered mode for short operations requiring preflight validation.
- No automatic retries, redirects, or payload persistence. Credential
  injection remains scoped to one transport snapshot. The request context
  cancels upstream I/O on disconnect, deadline or failed forwarding.
- Active request slots and executor revision leases are released after
  transfer cleanup. Route or grant edits continue to govern new operations;
  a running transfer remains subject to the existing lifecycle and
  listener-generation rules. Long-running transfers may make a bounded
  lifecycle operation time out while waiting for a lease to drain.

## Verification

Real socket tests cover fixed-size and chunked 2 MiB uploads, known/unknown
overflow, buffered preflight, SSE flushing past the old socket deadline,
per-Flux concurrency, response truncation and idle timeout, request idle
timeout, absolute duration, cancellation and recovery. Transport tests verify
configured DNS and response-header deadlines. The secured service-plane
integration additionally drives both 2 MiB upload forms through the actual
listener; native Debian smoke verifies a binary download through the
installed core. All earlier CI workflows remain unchanged.
