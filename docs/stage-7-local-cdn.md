# Stage 7D–7F — Local and mounted CDN

Schema stays 14. CDN is now an embedded HTTP capability. The executable
subset is one local or mounted storage resource, optional canonical
relative prefix, GET/HEAD, no processing pipeline, no cache policy.
Remote sources, ordered fallback and cache execution remain deliberately
unavailable rather than being ignored.

## Provision storage

A deployment administrator must approve the exact physical root in
/etc/conflux/conflux.env (or -storage-roots):

    CONFLUX_STORAGE_ROOTS=/srv/conflux/maps,/srv/conflux/releases

Restart core after changing the deployment allowlist. The default is no
approved roots. Register the same root via Resources or the protected
connectivity API. It must be readable/traversable by the non-root conflux
service. The existing systemd protections remain; no mount or write
privilege is granted. For a Proxmox-mounted NAS, select mounted and register
the actual mount point, not an interior directory; use a source prefix for
a subdirectory. An absent mount fails closed.

Register the CDN Flux with resourceRefs containing exactly that root ID:

    {"apiVersion":"conflux/v1alpha1","id":"maps","name":"Local Maps","type":"cdn","runtime":"embedded","enabled":true,"resourceRefs":["maps-root"],"settings":{"sources":[{"kind":"local","resource_id":"maps-root","prefix":"regional"}],"range_requests":true,"max_response_bytes":67108864}}

The interim Flux editor accepts CDN settings JSON; typed CDN and cache
editors remain 7S. Draft validation checks configuration, resource revision
and deployment allowlist, not disk or network health. The explicit protected
GET /management/v1/connectivity/{id}/storage-status reports availability
and revision without returning directory contents or raw OS errors. It
checks root traversal and mounted identity; actual file permissions are
checked on each open. Probes have a process-wide limit of four.

An enabled HTTPS listener and a read route are required, with a client
credential or mTLS identity authorized for flux:maps/read and GET/HEAD.
A request /maps/usa/nc.pmtiles with route prefix /maps maps to
regional/usa/nc.pmtiles under the chosen root. Query parameters do not
change the local object. No directory listing, upload, write or anonymous
access is introduced.

## Content behavior

- Streaming uses a pinned regular file descriptor and a bounded section
  reader. A growing file cannot extend a response; a truncated/failed
  transfer aborts rather than falsely completing.
- HEAD provides metadata without allocating or sending the object. GET
  supports full delivery, one range, suffix/open-ended ranges, and bounded
  multipart byte ranges. The Range header is capped at 1024 bytes and
  eight ranges; oversized/duplicate headers are rejected. Standard HTTP
  conditional headers, 206, 304, 412 and 416 are handled by ServeContent.
- A weak opaque ETag derives from file metadata and active Flux/resource
  revisions. Last-Modified uses the file timestamp. Weak ETags are not
  used as strong If-Range validators. Publish immutable map/artifact
  files by atomic replacement, not in-place edits during transfer.
- Max response bytes applies to the actual selected response (including
  multipart framing), not the whole file. Oversize GET returns 413 before
  content headers; HEAD can describe a much larger object. Per-Flux
  concurrency, absolute duration and idle writes are bounded. Kernel IO
  on a stalled NAS cannot always be interrupted; no unbounded read
  goroutine is created.
- Content type is derived from the extension, default octet-stream.
  Attachment disposition for active/unknown content, nosniff, sandbox CSP
  and no-store are retained. No cache is active at this checkpoint.

Each newly admitted transfer rechecks the desired Flux revision and
prepared storage resource revision. A storage edit fences the old
instance until the Flux is reapplied (or restored on restart from current
configuration). Previously opened descriptors retain their admitted
snapshot while the runtime lease drains. The resource registry cannot
grant arbitrary filesystem access or change the deployment allowlist.

CI covers secure reader reachability, large sparse-file ranges, validators,
bounded response size, multi-range, method denial, resource edit fencing,
restart recovery, and actual authenticated native CDN delivery and signed
rollback. Physical mounts on the user's LXC require separate verification.
