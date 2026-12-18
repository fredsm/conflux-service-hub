# Stage 7G-7I - remote and hybrid CDN

Schema remains **14**. No migration or deployment topology change.

* **7G:** Remote CDN sources use registered HTTP upstream resources, exact resource and Flux revisions, explicit egress CIDRs, existing TLS verification and optional typed Vault credentials (HTTPS only). No arbitrary URL forwarding, redirects, customer credential forwarding, query forwarding or environment proxy.
* **7H:** GET and HEAD use bounded streaming, request concurrency, duration, connect/header and body idle limits. Remote single byte ranges (closed, open-ended and suffix) are supported; the origin must provide a matching Content-Range on 206. Multipart ranges remain supported for local files only. An origin ignoring Range may return a full 200 within the configured transfer limit. Remote validators are namespaced by source and revision; invalid range metadata fails closed.
* **7I:** Ordered sources (up to eight, distinct resources) may combine local, mounted and remote backends. Every source maps the admitted route suffix beneath its own prefix. Explicit fallback occurs only on local not-found or origin 404; permission denial, unavailable mounts, redirects, TLS/credential/egress errors and upstream faults stop delivery. A source edit fences the running revision until reapplied. Hybrid responses suppress date-only freshness checks and date-based If-Range to avoid false validation across sources.

Example typed settings (resource references must exactly match the listed IDs):

```json
{
  "sources": [
    {"kind":"mounted","resource_id":"maps-nas","prefix":"tiles"},
    {"kind":"remote","resource_id":"maps-origin","prefix":"maps"}
  ],
  "fallback_on_not_found": true,
  "range_requests": true,
  "max_response_bytes": 67108864
}
```

Register the storage root and upstream separately, configure the upstream's egress and TLS, grant the Flux any required Vault record, and admit only read routes. Draft validation resolves source revisions without network traffic. The management console retains the existing JSON CDN editor; a typed source editor and advanced observability are scheduled later in Stage 7.

Delivery remains no-store, with no cache writes, background fetches or eviction. Cache policies cannot be activated yet. A late transfer failure aborts the connection rather than producing a misleading completed response. No upstream error body, redirect URL or cookies is returned.
