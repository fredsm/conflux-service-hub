# Stage 11M–11O — Advanced network routing, policy and optional SOCKS5

Schema **19** is a compatibility-marker migration. No tables change and
existing schema-18 configuration, revisions and identities are preserved.
Older schema-18 binaries must not interpret new security fields or SOCKS5
policy selectors. Use the normal independent updater migration/backup flow.

## 11M — Correlated destination routes

A destination policy may contain up to 32 named `routes`. Each specifies
a protocol (`tcp` or `udp`), exact hosts and/or DNS suffixes, ports and/or
inclusive port ranges, and CIDRs. When routes are present the global
allowlist still applies, and each resolved address must fit a **complete**
matching route. Matching routes form a union; order is irrelevant and no
implicit default route exists. TCP and UDP fixed endpoints remain fixed;
forward HTTP, CONNECT and SOCKS5 route only to their validated authority.
No transparent redirection, upstream balancing or SNI inspection is added.

## 11N — Destination policy

Existing exact host, port and CIDR policies retain their behavior. Optional
`allowed_host_suffixes` matches subdomains at DNS label boundaries only
(not the apex or an IP literal); list the apex explicitly when required.
`allowed_port_ranges` uses inclusive objects `{"first":8000,"last":8099}`.
At least one global host/suffix, port/range and CIDR is required. Explicit
`denied_hosts`, `denied_host_suffixes`, `denied_ports`,
`denied_port_ranges` and `denied_cidrs` override every allow and route.
All DNS results must pass both the shared transport fence and the immutable
per-authority route/deny snapshot before dialing any numeric address.
Protected service/management addresses, metadata and prohibited address
ranges remain excluded.

Example destination policy configuration (inside the connectivity definition):

```json
{
  "allowed_hosts": ["api.example.test", "events.example.test"],
  "allowed_cidrs": ["192.0.2.0/24"],
  "allowed_ports": [443, 9000],
  "denied_cidrs": ["192.0.2.10/32"],
  "routes": [
    {"id":"api","protocol":"tcp","hosts":["api.example.test"],"ports":[443],"cidrs":["192.0.2.0/28"]},
    {"id":"events","protocol":"udp","hosts":["events.example.test"],"ports":[9000],"cidrs":["192.0.2.16/28"]}
  ]
}
```

## 11O — Optional authenticated SOCKS5 CONNECT

On an already deployment-approved mTLS Forward Proxy listener, set
`allow_socks5: true` in the Forward Proxy Flux settings. The client must
establish TLS with its enrolled client certificate, negotiate ALPN
`socks5`, then perform SOCKS5 CONNECT. Grant the enrolled client scope
`flux:<id>/connect` and explicit policy method `SOCKS5_CONNECT`.
The SOCKS no-additional-auth method is usable only *inside* this authenticated
TLS connection; a normal plaintext SOCKS client cannot connect directly.
HTTP CONNECT authorization and methodless allow rules do not grant SOCKS5; methodless deny rules still deny it.
IPv4, IPv6 and canonical domain authorities pass the same destination
policy and peer checks as Forward Proxy. Only CONNECT is supported;
BIND, UDP ASSOCIATE, username/password, plaintext SOCKS and protocol
auto-detection are not supported. Existing HTTP/1.1 remains the default
ALPN. No extra port, root privilege, firewall rule or worker is introduced.
Session limits, byte budgets, idle and duration controls, revocation and
shutdown reuse the existing proxy and TCP relay.

Typed editors and native acceptance remain scheduled for 11V–11X.
