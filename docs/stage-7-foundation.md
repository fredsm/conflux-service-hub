# Stage 7A–7C — CDN, storage and cache contracts

Schema **14** is a compatibility boundary for typed CDN definitions and cache
policies. Migration adds the history marker and advances SQLite user_version
transactionally; existing resource records, credentials, grants, Fluxes,
pipeline revisions and settings are unchanged. Cache contents are disposable
and will not be stored in the authoritative configuration database.

## Typed configuration

Register sources in the existing protected connectivity API. A storage root
can describe a local directory (legacy omitted backend means local) or an
existing mount point. The writable flag is metadata only: Stage 7C implements
only read/seek access. CONFLUX never mounts a filesystem. A mounted resource
must identify the actual mount root, not a subdirectory; use a source prefix
to select a subdirectory.

    {"definition":{"id":"maps-root","name":"Maps","kind":"storage","storage":{"root":"/srv/conflux/maps","backend":"mounted"}},"expected_revision":0}

A reusable cache policy describes future bounded cache behavior, not a
separate runtime instance. No cache directory or object is created yet.

    {"definition":{"id":"maps-cache","name":"Map cache","kind":"cache-policy","cache_policy":{"mode":"disk","max_bytes":10737418240,"max_object_bytes":67108864,"default_ttl_seconds":60,"max_ttl_seconds":3600,"cache_ranges":true,"segment_bytes":1048576}},"expected_revision":0}

Modes are memory (maximum budget 256 MiB) or disk (maximum 1 TiB). Object
limits cannot exceed the budget. TTLs are positive, with default <= maximum
<= 30 days. Range caching requires disk and a power-of-two segment size
between 64 KiB and 8 MiB, within the object budget. Origin no-store/private,
unsupported variation and caller authorization will be enforced independently
of a policy. Cache sharing across Fluxes is not enabled by policy reuse.

Example CDN draft definition:

    {
      "apiVersion":"conflux/v1alpha1","id":"maps","name":"Map CDN",
      "type":"cdn","runtime":"embedded","enabled":false,
      "resourceRefs":["maps-root","maps-cache"],
      "settings":{
        "sources":[{"kind":"mounted","resource_id":"maps-root","prefix":"regional"}],
        "cache_policy_id":"maps-cache","range_requests":true,
        "max_response_bytes":1099511627776
      }
    }

Sources are ordered (1–8 distinct resource IDs), with explicit
fallback_on_not_found required for multiple sources. Each is local, mounted,
or remote. Remote uses a typed upstream resource and optional scoped
basic/bearer/api-key Vault reference; credential metadata must match and
requires HTTPS. Declare exactly the union of resource and secret references.
Only canonical relative prefixes are permitted; admitted route prefixes are
removed and the configured prefix prepended. Directory roots, dot segments,
encoded characters, duplicate/unknown keys and null settings are rejected.
No arbitrary URLs or pipeline attachments are supported. Runtime defaults:
64 MiB response cap (configurable up to 1 TiB), 16 concurrent requests, 300s
total duration, 60s response idle, 5s connect/15s response header deadlines.

The existing managed draft API validates typed dependencies and returns only
metadata. Draft validation reports configuration_valid separately from
activatable; neither filesystem access nor network calls take place. The CDN
and cache catalog entries remain **unavailable**; no new data-plane handler
is registered in this checkpoint. Legacy empty catalog drafts are preserved.

## Secure reader

The internal storage library accepts an exact operator-approved root, with
explicit protected roots (including custom state paths), and never grants
writes. The caller must provision trusted approved roots and pass deployment
state exclusions; this policy is not configurable by a service client.
Protected system/configuration directories cannot overlap roots. Linux uses
openat2 with no symlinks or magic links, beneath-root and no nested mount
crossings. Root-level mounts are allowed; mounted mode checks distinct mount
IDs against the parent, including bind mounts, on every open. An absent mount
must not expose fallback content. The reader opens a pinned O_PATH descriptor,
verifies a single-link regular inode, then opens that same inode via its own
/proc/self/fd entry. It never opens special files for data IO, follows a
symlink, lists a directory, or reopens the requested pathname after validation.
Files can be streamed or seeked with int64 offsets; callers own descriptors.
Non-Linux, unsupported kernels, unavailable procfs or restricted openat2
fail closed. Context cancellation is checked around opening; a stalled
network filesystem kernel operation may still block. Runtime integration,
deployment allowlist provisioning, mount health checks, streaming deadlines,
remote transport and active cache management belong to subsequent phases.
Trusted provisioning must exclude sensitive data exposed through aliases or
operator-created bind mounts; filesystem containment is not a sandbox for
a malicious privileged host administrator.

## Verification

Tests cover typed settings, mapping, dependency and revision validation,
schema-13 migration, protected roots, relative paths, symlinks, hard links,
FIFO and directory rejection, missing mounts and sparse-file offsets above
4 GiB. Native CI adds the Stage 6 schema-13 baseline and tests metadata
creation, typed draft validation, and refusal to activate the CDN. Real
Proxmox LXC kernel/mount behavior still requires acceptance testing.
