# Stage 6G–6I — HTTP processing and local services

Status: schema 12 unchanged. HTTP Proxy and API Relay may execute pinned
request and response pipelines. Direct Handler and Transform are available
as embedded HTTP services. Crypto capability remains unavailable. No new
listener, worker, privilege or network transport is created.

## 6G — Request processing

Attach an exact published pipeline revision to the Flux definition (not to
client input):

```json
{
  "apiVersion":"conflux/v1alpha1",
  "id":"routing-relay",
  "name":"Routing relay",
  "type":"api-relay",
  "runtime":"embedded",
  "enabled":true,
  "resourceRefs":["routing-origin"],
  "requestPipeline":"normalize-request",
  "requestPipelineRevision":1,
  "responsePipeline":"normalize-response",
  "responsePipelineRevision":2,
  "settings":{
    "upstream_id":"routing-origin",
    "methods":["POST"],
    "upstream_path":"/route",
    "streaming":false
  }
}
```

Both the ID and positive revision are required. The immutable plans are
compiled during preparation; a subsequent pipeline publication does not
modify the active revision. Unversioned legacy metadata is not executable.
The existing native listener must admit the identity, route, method and
desired Flux revision, and the executor must hold its exact running lease.

After method, concurrency, path/query, framing, input size and idle checks,
the request plan operates on the bounded body. JSON requires application/json
or application/*+json; text accepts text/* and form-urlencoded; bytes accepts
arbitrary content type. All processed payloads must be uncompressed (absent
or identity encoding); JSON/text charset, when present, must be UTF-8.
Invalid input fails before upstream dispatch. Output media type is derived
from the compiled format (JSON, plain text, octet stream or form encoding).
Framing and stale representation metadata are removed and length is
recomputed. Path, query, method, origin and security/credential headers cannot
be changed by a plan. The existing scoped upstream transport applies its
registered egress, TLS and Vault authentication rules after processing.

## 6H — Response processing

When a response pipeline is attached, the upstream request asks for identity
encoding. A bounded complete response read and transformation must succeed
before forwarding response headers or a body. Unknown lengths are checked
with one overflow probe; length mismatch, trailers, compressed bodies and
invalid content types fail closed. The existing response header allowlist
and Location rules remain, with stale representation metadata removed:
content length/encoding, digests, range and cache validators, content
disposition/language and input media type. A transformed body receives the
correct output type and length; no-store and nosniff remain mandatory.
No arbitrary header-value processing is exposed yet.

Range and conditional-range/cache requests are rejected when a response
pipeline is attached; partial (206) responses are not transformed. HEAD
and bodyless 204/205/304 responses do not execute the response pipeline;
stale representation metadata is removed and HEAD does not claim an
uncomputed length. The pipeline applies to other body-bearing status codes,
including upstream errors. Request failures use bounded 400/413/415/408
responses; upstream/response failures use 502/504; budget exhaustion uses
429. Raw payloads and error internals are never logged.

All current processing operations require bounded buffering. Attaching
either pipeline to streaming=true is rejected, not silently buffered.
Unattached Fluxes retain the established Stage 5 behavior. The existing
buffered request ceiling is 1 MiB; processed response input/output is
limited by the configured pipeline and Flux caps. Core's engine accounts
for transport buffers using a separate shared 64 MiB reservation budget
in addition to its 64 MiB execution working allowance. This is a conservative
admission budget, not a total process heap cap.

## 6I — Direct Handler and Transform

A static Direct Handler can be configured using the existing Flux draft API,
validate and activate flow, or the interim JSON settings editor:

```json
{
 "apiVersion":"conflux/v1alpha1",
 "id":"local-health",
 "name":"Local health",
 "type":"direct-handler",
 "runtime":"embedded",
 "enabled":true,
 "settings":{
   "mode":"static",
   "methods":["GET","HEAD"],
   "static_format":"json",
   "static_body":"{\"ok\":true}"
 }
}
```

Static responses are nonempty JSON or plain text, up to 8192 bytes,
and must not contain secrets. Requests with bodies are rejected. The
processor returns HTTP 200, with HEAD omitting the body.

For processing, use type direct-handler or transform, mode process and
a pinned requestPipeline/requestPipelineRevision. The plan may declare
direct (preferred) or request direction for compatibility; its output is
the local response. An optional pinned response pipeline must accept
the previous output format. Transform requires processing mode. These
services have no upstream, resource refs, secret refs or arbitrary
network/OS access. Settings accept explicit allowed methods, request and
response byte limits (up to 8 MiB), duration, idle and concurrency bounds.
They use the same authorized HTTPS route admission, leases, start/stop,
revision replacement, no-store responses and HTTP activity counters.
No new automatic listeners/routes or anonymous endpoint is created.

Pipeline registry publication is still through trusted internal store methods
at this checkpoint. Full authenticated registry/profile API and Pipeline
Builder follow in 6O/6P; the existing Flux editor can attach exact published
IDs/revisions and edit direct settings without silently dropping pins.

## Verification

HTTP adapter tests exercise request/response mapping, no forwarding on bad
input, malformed/compressed/partial/oversize upstream failure, no-body
responses, stale pins, streaming incompatibility and direct local dispatch.
Core restart tests verify immutable published pins are restored. Native CI
exercises the new direct service through an explicitly authorized HTTPS
route and verifies restoration after signed rollback, while retaining all
Stage 5 proxy/relay and streaming gates.
