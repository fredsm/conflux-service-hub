# Stage 4A–4C: Connectivity configuration foundation

Status: **configuration only**. This checkpoint does not open a service socket,
contact an upstream, resolve DNS, read a storage root, or activate a Flux.
Existing management HTTPS and the independent readiness probe remain isolated.

## 4A — Typed shared resources

Schema 8 extends the existing schema-3 resource registry with a managed
revision sidecar. Legacy opaque definitions are preserved without migration
into the typed API; they cannot be overwritten or returned by it. IDs share
the original resource namespace, kinds are immutable, and a retired ID
cannot be reused. The cap is 512 live managed definitions. Persistent
configuration, not the traffic path, is stored in SQLite.

Each definition has `id`, `name`, `kind` and exactly one corresponding
configuration object. All IDs are lowercase ASCII identifiers (maximum
63 characters); unknown fields and mixed kinds are rejected. Descriptive
names and all other metadata must not contain credentials.

* `upstream`: an HTTP(S) origin only (scheme, hostname/IP, optional port).
  No credentials, path other than /, query, fragment, or URL interpolation.
  HTTPS is default; HTTP requires explicit `allow_plain_http: true`.
  This is metadata, not permission to dial. Verified TLS, egress controls,
  DNS/IP filtering, and Vault credential delivery must precede network use.
* `storage`: a canonical absolute Linux path other than /. This represents
  operator-supplied local storage or a pre-mounted NAS root. Read-only by
  default; `writable: true` records desired access, not an OS permission
  grant. Lexical validation is not a filesystem security boundary;
  containment, symlink-safe access, ownership and systemd permissions are
  mandatory before a file-serving capability opens any path.

## 4B — Listener and route configuration

* `listener`: canonical literal IP:port and protocol `https` or `http`.
  Plain HTTP definitions are loopback-only. Wildcard HTTPS addresses are
  permitted as metadata; no public bind is made. Port 0, zones, multicast,
  IPv4-mapped IPv6 and malformed addresses are rejected. Same TCP port
  conflicts on the same address or when either address is wildcard, even
  across address families. Actual OS port reservation, management/probe
  exclusion, and certificate validation are separate future gates.
* `route`: existing typed listener ID, explicit host (canonical lowercase
  hostname/IP or `*`), canonical path prefix, target Flux ID, and a
  required policy action (`read`, `write`, `invoke`). Duplicate
  listener/host/prefix combinations are rejected. Routes can refer to
  prospective Flux IDs so they can be prepared before capability deployment;
  actual activation must resolve a running, authorized target. A stored
  route is not an authorization grant.
* Pure router compilation validates the full graph and copies route
  metadata. Exact host beats wildcard, then longest segment-boundary
  prefix wins. Noncanonical paths (encoded characters, dot segments,
  empty segments and trailing slashes other than /) and invalid hosts
  are rejected. Request canonicalization and broader path compatibility
  must be explicitly decided before external HTTP support.
* All create/update/delete operations check the graph transactionally.
  Deleting referenced listeners or any resource referenced by a Flux
  definition, draft or revision is denied.

## 4C — HTTPS management API and privilege boundary

Only authenticated humans use these endpoints. Administrators can
read and mutate; operators and security administrators can read;
viewers and machine clients cannot access the registry. All writes
require CSRF and recent reauthentication, checked again in the
transaction with the audit record.

| Method | Path | Description |
|---|---|---|
| GET | /management/v1/connectivity?after=ID&limit=50 | Typed metadata page, mode=configuration_only |
| GET | /management/v1/connectivity/{id} | Definition and revision |
| PUT | /management/v1/connectivity/{id} | Create or replace with expected revision |
| DELETE | /management/v1/connectivity/{id}?expected_revision=N | Retire irreversibly if unreferenced |

Create with expected_revision=0, then use the returned revision for
subsequent changes. Kind changes, stale revisions, ID reuse, and conflicts
return 409. Missing/incompatible route references return 400. No runtime
activation endpoint is exposed.

Example definitions inside a PUT request:

    {"definition":{"id":"routing-origin","name":"Routing engine","kind":"upstream","upstream":{"origin":"https://routing.internal:8443"}},"expected_revision":0}

    {"definition":{"id":"edge","name":"Service ingress","kind":"listener","listener":{"address":"0.0.0.0:9443","protocol":"https"}},"expected_revision":0}

    {"definition":{"id":"routing-route","name":"Routing API","kind":"route","route":{"listener_id":"edge","host":"conflux.home","path_prefix":"/route","flux_id":"routing","action":"invoke"}},"expected_revision":0}

    {"definition":{"id":"maps-root","name":"Map storage","kind":"storage","storage":{"root":"/srv/maps"}},"expected_revision":0}

Schema 8 needs the matching independently provisioned updater. Previous
schema-7 updaters reject schema-8 manifests; do not bypass that check.
The migration leaves existing users, sessions, Fluxes, Vault records,
legacy resources and keys unchanged. Recovery after a cross-schema failure
continues to require explicit operator action.

## Remaining Stage 4 gates (proposed phase breakdown)

* 4D–4F: [implemented certificate and trust profile registry, Vault-backed material, validation and safe rotation](stage-4-tls.md) on schema 9.
* 4G–4I: inbound TLS/mTLS, machine certificate identity and authorization,
  verified outbound TLS and constrained egress.
* 4J–4L: actual listener ownership/reservations, connection management,
  secure routing and immutable runtime configuration activation.
* 4M–4O: management console, observability and end-to-end/native acceptance.

The HTTP proxy, API relay and streaming implementation remains Stage 5.
Storage access and CDN delivery remain Stage 7. Apply the data-plane
security gates before exposing user traffic.

**Stage 4G–4I follow-up:** [secure transport](stage-4-transport.md) adds explicit upstream CIDR allowlists and verified TLS/mTLS transport builders; no production service sockets are active yet.
