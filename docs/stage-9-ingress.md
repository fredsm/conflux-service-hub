# Stage 9M–9O — Independent ingress and listener recovery

Schema: 16 (unchanged). Existing installations retain embedded listener ownership.

## 9M — Process-separated ingress

A trusted Core caller can opt in to the Linux acceptor through `App.EnableIndependentIngress`. Core starts the same installed binary with the exact private `--ingress-bootstrap` argument, under the same non-root identity, with an empty environment. The acceptor receives its validated TCP bind specification solely through an inherited anonymous Unix sequenced-packet channel. There is no filesystem socket, TCP control port or database connection. Kernel credentials authenticate each message against the expected PID, UID and GID. An inherited lifetime pipe closes the acceptor on Core termination; Core reaps it and escalates an unresponsive shutdown.

The acceptor owns the listening TCP socket but does not terminate TLS, parse HTTP, access Vault, or execute Fluxes. One accepted descriptor is transferred using SCM_RIGHTS per Core accept credit. Core checks that the descriptor is a connected TCP socket for the expected local address family and port; malformed messages or descriptors fail closed.

## 9N — Listener ownership reconciliation

The existing Core listener plan remains authoritative. Protected addresses, enabled state, TLS material, generation checks, mTLS, client authorization, request routing and execution placement remain unchanged. Core's existing 64-connection bound is acquired before issuing an accept credit. Existing HTTP and HTTPS handlers are reused, including streaming and worker-aware dispatch. The management/probe sockets and other service protocols are unaffected.

The ownership transition retires the old listener before binding a replacement; live generation changes terminate old sessions as before. A bind failure never falls back to embedded ownership. Listener status/diagnostics expose ownership, the observed process PID, and retry state.

## 9O — Recovery

One-second idle accept leases and a three-second exchange timeout detect a stalled acceptor while Core is accepting. Process exit also breaks a blocked accept when all connection slots are occupied. Unexpected termination closes remaining service connections and triggers reconciliation. A failed owner or bind is retried with generation-scoped exponential delays (2, 4, 8, 16, 30 seconds maximum); a new desired generation clears that fence, and a healthy owner resets the failure count. Normal shutdown drains requests and waits for the owner to be reaped within the shutdown context.

Linux tests exercise actual subprocess launch, descriptor transfer, authentication failure, idle exchanges, port conflicts, process death and recovery, embedded-to-independent transition, and the existing listener integration suite including TLS/mTLS and authorization. An unprovisioned bootstrap must fail.

## Deployment boundary

This is an internal opt-in foundation, not a new production service unit or an independently exposed TLS/HTTP server. The acceptor shares Core's operating-system identity; process separation is not a privilege sandbox. The current CLI, systemd units, Update Manager, signed-release layout and default embedded execution are unchanged. Deployment-level activation and stronger OS isolation remain later Stage 9 work.
