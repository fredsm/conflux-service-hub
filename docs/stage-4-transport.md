# Stage 4G–4I — Secure service transport

This checkpoint supplies the runtime building blocks for inbound TLS/mTLS,
certificate identities and policy admission, and verified outbound transport.
The management plane is unchanged. Service sockets are not opened by the
production process yet; Stage 4J–4L integrates listener lifecycle, route
dispatch, authorization and snapshot replacement.

## 4G — Inbound TLS

A configured HTTPS listener must have a valid server certificate profile
before a TLS snapshot can be constructed. The builder decrypts only pinned
Vault material, validates its chain, purpose, time and declared SANs, and
hands the key to trusted in-process TLS code. TLS 1.2 and 1.3 are supported,
with modern TLS 1.2 cipher suites. The initial ALPN is HTTP/1.1. Unknown
SNI is rejected; clients without SNI are accepted only for a certificate
profile explicitly declaring an IP SAN. Session tickets are disabled.

When a client trust profile is set, TLS requires a client certificate and
validates it against the explicitly configured **custom-only** CA pool.
System/public CA trust is not acceptable for client identity. Strict leaf
usage, certificate strength and chain checks apply. Server-only TLS
provides encryption, not client authorization.

## 4H — Certificate identity and authorization

Enroll public leaf-first certificate PEM (and any intermediate chain) for
an existing enabled client identity. The private key stays with the client.
Enrollment verifies the certificate against a named private trust profile,
checks explicit client-auth usage and captures the exact SHA-256 leaf
fingerprint. Being signed by the CA does not itself grant any access.

Protected management API (existing HTTPS human session, ClientWrite
permission, CSRF on writes, recent authentication for mutation):

* GET /management/v1/clients/{id}/certificates — metadata, pagination.
* POST /management/v1/clients/{id}/certificates — enroll a certificate.
* DELETE /management/v1/clients/{id}/certificates/{fingerprint} — revoke.

Example enrollment body:

    {"label":"CALLISTO watch","trust_profile_id":"private-trust","certificate_pem":"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n","scopes":[{"resource":"flux:maps","action":"read"}],"expires_in_seconds":2592000}

The default expiry is 30 days, configurable from 60 seconds to 365 days
and capped by certificate expiry. At most 16 active certificates per client.
Enrollment and listing return metadata only; no public PEM or key is
stored in the client credential record. A fingerprint can never be re-enrolled
or assigned to another identity, even after revocation. Rotate by enrolling
a distinct new leaf, then revoking the previous fingerprint. Disabling a
client permanently revokes its certificate credentials as well as bearer
credentials.

Request admission takes the actual completed native TLS connection state
and a server-derived route/resource/action/method. It rechecks current
listener trust, Vault validity, the leaf chain and identity, expiry and
revocation, client enablement, exact credential scope, then existing enabled
policies. Explicit deny wins; absent allow denies. Only service/resource
scopes can be enrolled — no management permissions. Certificates from the
same CA that are not enrolled cannot access a service. Last-use metadata
is throttled and scope/policy denials audited. A trust change can invalidate
enrollments immediately, so overlap authorities and rotate clients first.
Active enrollment references protect against trust profile deletion and
switching to public trust. Certificate revocation stops subsequent request
admissions even on an existing connection; already-admitted work is not
forcibly interrupted.

## 4I — Outbound TLS and explicit egress

An upstream uses a single registered HTTP(S) origin. HTTPS verifies the
upstream hostname and chain using the explicitly specified trust profile
(or OS roots if none is specified), with an optional pinned client
certificate profile for mutual TLS. There is no insecure mode.
Plain HTTP requires the existing explicit allow_plain_http switch.

Example upstream definition:

    {"id":"routing","name":"Routing engine","kind":"upstream","upstream":{"origin":"https://routing.home:9443","trust_profile_id":"private-trust","client_certificate_profile_id":"service-client","allowed_cidrs":["192.168.20.15/32","fd12:3456::15/128"]}}

Configure up to 32 canonical specific network CIDRs; /0 is rejected.
Existing upstream metadata without CIDRs is preserved but cannot construct
a usable outbound client. Loopback requires both a matching CIDR and
allow_loopback=true. Link-local, multicast, unspecified, selected metadata
addresses, NAT64 ranges and the default loopback management/readiness
ports are blocked; the future runtime must supply all configured protected
management and probe bind addresses. Private LAN addresses are allowed
when explicitly included.

All DNS answers must pass the egress rules (including mixed-answer
protection). Dialing uses only the approved numeric address, while HTTPS
keeps original hostname/SNI verification. Requests cannot select another
origin or override Host. No automatic redirect following, environment HTTP
proxies, CONNECT, or protocol upgrades. Connection/header/dial limits are
bounded; no body buffering and no blanket total timeout, allowing future
long streams under request contexts and route-specific limits.

## Compatibility and remaining work

Schema 10 adds the certificate credential table and indexes. Existing
schema 9 data, bearer credentials, policies and Vault material remain
intact. Use a compatible signed updater; older executables will refuse the
new schema.

Real test listeners exercise secure handshakes and live authorization.
These are not production service listeners. Stage 4J–4L needs to own
socket binds, protected management addresses, route resolution, snapshot
replacement on configuration/Vault changes, active connection draining,
and service-level access admission. Stage 5 and beyond will implement
actual forwarding and streaming services. No ACME, CRL/OCSP fetching,
certificate issuance or TLS passthrough is included here.

**Stage 4J–4L follow-up:** [live listener runtime](stage-4-runtime.md) integrates these builders with production opt-in listeners, current generation checks, authorization and protected outbound runtime entry. No actual forwarding capability is registered yet.
