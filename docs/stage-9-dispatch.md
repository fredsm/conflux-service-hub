# Stage 9J–9L — Authenticated dispatch and placement reconciliation

Schema **16** is unchanged. This checkpoint enables the first real
cross-process HTTP execution path for **dependency-free static Direct Handler
Fluxes only**, under an explicit trusted Core supervisor opt-in. The existing
CLI/default deployment continues embedded execution. No new public listener,
unit, executable, database migration, or management launch command is added.

## 9J — Cross-process dispatch

The service plane retains the complete TLS/mTLS, client credential, live
listener, policy, route, method and desired-revision admission boundary.
The gateway sends an exact Flux ID/revision, method, canonical path, admitted
route prefix/action, and range-presence flag to its assigned child. It never
exports TLS identity, authentication headers, client tokens, cookies,
principal attributes, arbitrary request headers or query strings.

Each child binds a distinct socket inside a supervisor-created private
directory. Both parties verify the expected kernel PID/UID/GID; the child
acknowledges readiness only after binding. A connection carries precisely
one request. The supervisor routes by the reserved exact assignment, never
a client-supplied worker ID. Core repeats the desired/group revision check
before dispatch; the child checks its immutable catalog and the route/method
envelope. No fallback to another worker, older revision or embedded execution
is possible for worker desired placement.

The child reuses the existing static Direct Handler and bounded processing
engine without database, Vault, upstream, storage or pipeline adapters.
Only static Direct Handler definitions with no dependency refs, policy
reference, or request/response pipeline are activatable. Other worker
candidates remain metadata/draft-only. The shared worker capacity is checked,
and groups with nonzero CPU/memory limits cannot activate before real
OS enforcement is available.

## 9K — Bounded streaming transport

Metadata is length framed using the existing strict JSON codec; response
headers are restricted to Content-Type, Content-Length, Cache-Control and
X-Content-Type-Options. Status and assignment are validated before the
gateway commits headers. Responses are sent in chunks of at most 64 KiB with
an explicit end marker; the gateway copies in 32 KiB buffers, enforces its
configured byte limit (with a small error-response allowance), checks declared
length and treats premature EOF or excess data as an aborted response.
After response commitment, a broken stream aborts HTTP instead of replacing
it with another status or retrying. HEAD is bodyless. Context cancellation
closes the independent request socket, not every request in the worker.

Generic bounded chunk primitives support both stream directions; this first
activated Flux is deliberately bodyless. Core rejects request bodies and
the child requires a zero-length terminated request stream. This is not yet
a full-duplex upload/proxy or large-file worker implementation. The existing
embedded large-file, proxy, CDN and file-service streaming are unchanged.

## 9L — Desired/observed placement

The in-process supervisor opt-in attaches the coordinator and explicitly
enables only the restricted static-worker desired-state write path.
Configuration/draft validation reports activatable only under that opt-in
and the supported dependency-free contract. Shared plans use the current
group revision and sorted exact member revisions; dedicated plans contain
one member. Worker process IDs are deterministic, bounded, and derived by
Core. Enabled desired worker placements are limited to 64 processes.

The coordinator stops obsolete assignments before starting replacements;
the existing embedded instance must stop before migration to a worker.
A return to embedded waits for the previous worker ownership to end.
Failed activation leaves desired state durable and observed status separate.
A periodic reconciliation (five-second interval, bounded pass) retries
failed processes with exponential backoff from two seconds up to one minute,
resetting when the plan changes or a worker is stable for a minute.
Group disable/change denies new worker requests immediately through the live
admission fence; stale membership cannot register. Worker metrics remain
unavailable rather than substituting embedded counters.

Core startup without the opt-in restores existing embedded Fluxes as before
and does not run saved worker desired placements. Core shutdown cancels
reconciliation, closes workers, reaps children and removes their private
socket directories before closing the broker/database.

## Remaining boundaries

Workers are still trusted same-account processes, not OS sandboxes.
Production deployment authorization, separate identities and real cgroup
enforcement remain later checkpoints. Independent ingress/listener recovery
follows in 9M–9O; network/storage/crypto capability delegation, live revocation
and cache/transfer coordination must precede broader worker Flux activation.

## Verification

Portable framing and chunk tests cover byte caps, truncated frames, explicit
completion and response assignment/header validation. Linux integration tests
exercise authenticated multi-megabyte chunk transfer and real Core-to-child
static dispatch, HEAD, wrong revision, missing admission, dedicated/shared
migration, group revision revocation and return to embedded. Foundation and
Native Deployment CI are the verification gates.
