# Stage 9D–9F — Local worker registration and scoped snapshots

Schema remains **16**. This checkpoint establishes internal contracts; it does
not start a worker or listen on a socket during Core startup. Embedded execution,
existing management and updater interfaces, and deployment remain unchanged.

## 9D — versioned local IPC

The worker IPC library uses a single Linux Unix-domain stream connection for
one registration request and one response, with 4-byte big-endian length
framing, strict JSON, protocol version 1, 1 MiB maximum frame size, bounded
nesting, and rejection of duplicate/unknown wire fields. A maximum of 16
simultaneous admitted connections have a five-second deadline; excess
connections are closed. Cancellation closes the listener and sessions.
Non-Linux transport is explicitly unavailable. The socket is distinct from
the updater and has no TCP or management route.

The supervisor must provision a canonical absolute path in a Core-owned
0700 (private) or 0750 (group-traversable) directory with trusted nonsymlink
ancestors. Socket permissions are 0600 or 0660 respectively; group ownership
must match for group traversal. Existing paths are not replaced. On normal
shutdown only the originally bound socket inode is removed.

## 9E — process identity and registration

Both ends verify Linux kernel SO_PEERCRED against an explicitly trusted
UID/GID/PID. Core-side launch tickets are generated with 256 bits of randomness,
stored only as hashes, single use and valid for 30 seconds. The supervisor
issues the ticket in-process for an exact process identity and immutable plan;
workers cannot specify or expand their assignment. A dedicated plan has one
Flux, and a shared plan pins one group and up to 64 distinct Flux revisions.
At most 64 launch registrations are tracked; overlapping Fluxes, group IDs,
worker IDs and peer identities are rejected while a registration is reserved.

Revocation and Core shutdown invalidate registrations. Successful registration
metadata expires after 60 seconds. This is not a heartbeat, lease, service
activation, resource acquisition or proof of process health. The later
supervisor must transfer tickets through a private inherited channel, manage
process lifetime and enforce limits. Neither command-line nor environment
distribution is supported by this checkpoint. The protocol deliberately offers
no secret lookup, arbitrary commands, database access or administrative calls.

## 9F — scoped, revision-pinned configuration

Core resolves a supervisor plan in a single SQLite transaction, requiring
current enabled desired Flux revisions and, for shared placement, an enabled
current group revision with sufficient capacity. A draft, stale revision, or
embedded/file-service placement cannot be used. The result contains exact
typed Flux configuration, group limit metadata, immutable pipeline revision
identifiers, current referenced resource revisions (including reachable TLS
profiles), and Vault record/version metadata for granted references or pinned
TLS material. Each definition is limited to 32 KiB and 128 dependency pins.
Worker and Core independently validate the assignment and the bounded response.

No resolved Vault value, Vault key, TLS private key, policy database, physical
storage handle, upstream client, or pipeline executor is exported. Pins
describe metadata at the transaction boundary, not a future authorization
grant. Live authorization, dependency drift detection, transport dispatch,
cache coherency and revocation during execution remain later work. The existing
desired-state gate still rejects non-embedded activation; tests use a fixture
only to exercise snapshot resolution.

## Verification gates

Tests cover framing, invalid/duplicate fields, stale assignment, ticket replay,
process binding, duplicate ownership, expiry, revocation during resolution,
mismatched snapshots, Linux peer verification, existing-path safety, socket
cleanup, transactional draft/desired fencing, scoped resource and Vault metadata,
and stale/disabled group or revoked grant. Run both Foundation and Native
Deployment CI before 9G–9I (worker runtime and supervision).
