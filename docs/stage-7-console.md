# Stage 7S–7U — CDN console and acceptance

Schema **14** remains unchanged. This checkpoint completes Stage 7's
implementation. The management console and API use the existing session,
RBAC, CSRF, draft lifecycle, audit and revision checks; there is no alternate
client-side authorization mechanism or new listener.

## 7S — Typed resource and CDN configuration

Resources includes storage roots, upstream origins and cache policies.
Administrators can create, edit or delete registry metadata using optimistic
revision checks. Storage write eligibility is explicitly marked as future
metadata; no Stage 7 storage operation writes files. A storage check reports
availability, revision, backend, read/seek capabilities and active/maximum
reader counts. It does not list files or test a specific object.

A cache policy describes a per-Flux cache, not shared data. Configure memory
or disk, total and per-object byte budgets, default and maximum TTL, and
optional aligned disk range caching. Values are expressed in bytes and
seconds. The same typed policy can be used by different Fluxes. Their cache
entries, metrics and purge lifecycles remain independent.

In Fluxes → New draft → Content Delivery, choose one to eight ordered local,
mounted or remote sources from the registry. Source 1 has priority; each
additional source is a fallback on genuine not-found only. Move earlier
reorders the complete source including its mapping and credential reference.
Source prefixes are canonical relative paths. Local and mounted source
selectors filter by backend; remote selects upstreams. For remote origin
authentication, enter an existing Vault reference and (for API keys) the
header name, never the credential value. The form derives exact resource and
secret reference sets automatically. CDN is embedded, GET/HEAD read-only;
pipeline fields are not applicable. Existing valid CDN settings are loaded
into the editor, and legacy empty drafts must specify a source before saving.

The server independently validates all fields and dependencies. If resource
listing is unavailable the form accepts existing IDs without granting access.
The validation dialog separates configuration and activation readiness,
displays pinned source/cache revisions, and explicitly states that filesystem
and network testing were not performed. Activation creates a desired Flux
revision. A changed source/cache resource fences the old runtime; review and
activate a fresh draft/revision before resuming delivery.

## 7T — Deployment and operational runbook

1. Provision a local directory or mount inside the LXC. Grant the non-root
   conflux service read and traversal access only. For mounted resources,
   register the exact existing mount point (including a bind mount); use
   a source prefix for any subdirectory. CONFLUX never mounts drives.
2. Add the exact approved physical root(s) to the root-owned
   /etc/conflux/conflux.env, for example
   `CONFLUX_STORAGE_ROOTS=/srv/conflux/maps,/srv/conflux/artifacts`.
   Restart core after changing this deployment-controlled allowlist. Do not
   approve system, application state, Vault, updater or cache directories,
   or mounts exposing sensitive data. The default allowlist is empty.
3. Register the storage resource in Resources. Use Check storage to verify
   the approved root or mounted identity. For remote sources instead register
   the origin and explicit allowed CIDRs, appropriate TLS trust, optional
   client certificate, and scoped Vault operation grants as required. Do not
   use an arbitrary caller-selected URL.
4. Create a reusable cache policy if needed. For PMTiles, choose disk and
   aligned ranges (for example 1 MiB segments), appropriate disk budget,
   TTL and object cap. For large full downloads increase the Flux response
   cap and duration deliberately. A range response cap applies to delivered
   bytes, not total file size.
5. Save the CDN draft, Validate, then Activate. Enable an HTTPS service
   listener with an appropriate TLS profile and a read route targeting the
   Flux. Grant a client credential or mTLS identity the specific
   flux:<id>/read scope and GET/HEAD access via policy. Avoid exposing
   management endpoints on the service port. Service credentials are
   distinct from the human management session.
6. For a route prefix /maps and source prefix regional, a request for
   /maps/usa/nc.pmtiles maps to regional/usa/nc.pmtiles under the resource.
   Example checks from an authorized client, with the correct CA and token:
   
       curl --cacert ca.pem -H "Authorization: Bearer $TOKEN" -I https://maps.home/maps/usa/nc.pmtiles
       curl --cacert ca.pem -H "Authorization: Bearer $TOKEN" -H "Range: bytes=0-16383" -D headers.txt -o tile.bin https://maps.home/maps/usa/nc.pmtiles

   Verify Content-Length for HEAD, 206 and Content-Range for a satisfiable
   range, and 416 for an unsatisfiable range. An anonymous request must be
   denied. Do not disable TLS verification for acceptance.
7. Use HTTP activity to inspect revision-scoped transfer, source and cache
   counters. Check source misses separately from failures. Downstream
   Cache-Control remains no-store; an internal hit is visible in metrics,
   not a promise of public browser caching. Authentication/custom TLS
   origin profiles bypass internal caching. Purge applies only to the
   specified running observed Flux revision, requires recent reauthentication
   and CSRF, and is audited. It does not purge other Fluxes using the policy.

## 7U — Acceptance matrix

Foundation CI preserves Go unit/race/vet, AMD64/ARM64 builds, all legacy
console tests and the boot smoke test. New pure console tests verify defaults,
ordered source swapping, round-trip settings, mode-specific resource options,
deduplicated references, limits and cache policy serialization. Browser
smoke covers storage checks, disk cache editing, typed hybrid draft creation,
reordering, editing, validation, activation, source activity, purge and
viewer read-only behavior. Native CI keeps the existing historical upgrade
baselines and exercises schema-13 migration, signed offline upgrade and
rollback, authenticated local/range delivery, hybrid local precedence,
not-found remote fallback, denied symlink (no fallback), whole-object cache
freshness/bypass, diagnostic access boundaries and revision-fenced purge.
No deployment topology or database migration changes are introduced.

Real LXC acceptance remains separate: verify actual NAS mount/unmount
behavior and missing-mount fail-closed operation, systemd access to approved
roots, a large sparse or PMTiles file beyond 4 GiB, cache pressure/expiry,
origin TLS trust and credential revocation, large transfers behind the
existing Nginx proxy, interrupted clients, and restart/upgrade recovery.
Record the tested release and schema, root/mount type, HTTP statuses and
metrics (never credentials). Do not run the destructive disposable-runner
native script on the deployed LXC.

## Stage 8 handoff and limitations

Read-only scoped storage, object metadata, bounded readers, canonical paths,
registry revisions and authorization callbacks are reusable foundations.
SFTP, HTTPS uploads, WebDAV, listing, atomic writes, quotas and filesystem
mutation require their own security and protocol implementation. Stage 7
does not add them. The disk cache is disposable, not durable authoritative
storage; no shared cache, stale delivery, path-specific purge or background
origin fetch is implemented. Kernel-stalled filesystem operations are
bounded by concurrency slots but cannot always be interrupted.
