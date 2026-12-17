# Stage 6A–6C — Processing foundation

Status: internal pipeline contracts, schema 12 and bounded execution only.
No new data-plane capability, listener, management route, Vault key type,
mapping operation or cryptographic operation is enabled. HTTP Proxy and API
Relay remain unchanged and still reject pipeline attachments at runtime.

## 6A — Contracts

The internal processing package compiles a versioned, declarative pipeline:

```json
{
  "apiVersion": "conflux/pipeline/v1alpha1",
  "id": "normalize",
  "name": "Normalize",
  "directions": ["request", "direct"],
  "input_format": "bytes",
  "output_format": "bytes",
  "limits": {
    "input_bytes": 1048576,
    "intermediate_bytes": 1048576,
    "output_bytes": 1048576,
    "duration_millis": 1000
  },
  "steps": [
    {"id": "check", "operation": "require-nonempty"},
    {"id": "size", "operation": "limit-bytes", "limit_bytes": 65536}
  ]
}
```

Supported directions are request, response and direct. Formats are bytes,
text (UTF-8) and JSON (syntax validation only); the initial steps preserve
format. The initial operation library contains identity, require-nonempty
and limit-bytes. No arbitrary code, network, nested pipelines, profiles,
or secret dependencies are accepted. Closed typed configuration rejects
unknown/duplicate keys, nulls, trailing values, invalid limits and
duplicate step IDs. Definitions are at most 32 KiB, with 1–32 steps,
1 byte–8 MiB input/intermediate/output limits and 1–30,000 ms duration.

## 6B — Schema 12

An additive transactional migration creates pipeline_heads, pipeline_revisions
and pipeline_drafts. No existing definition or Vault ciphertext is rewritten.
Legacy generic pipeline resources remain metadata only and are not promoted.
The independently deployed updater built from this source supports schemas
3–12; the previous schema-11 updater must be independently replaced before
a schema-12 core upgrade. Existing updater health checks, database identity,
signature verification, migration preview, backup and recovery remain in force.
Do not enable automatic cross-schema installation or run the fresh installer
on a deployed system. Follow the matching signed release maintenance runbook
and retain coordinated database and Vault-key backups. The current Stage 4
LXC is not modified by this development checkpoint.

The internal registry checks the current base revision and a content token
on draft edits, deletion and publishing. Publishing creates a new immutable
revision and removes the consumed draft in one transaction. Published
revisions cannot be edited or deleted at this checkpoint. To revert a
pipeline definition, create a new draft from an older revision and publish,
or explicitly pin a Flux back to the old revision. Registry reads are bounded;
consumer inspection identifies desired, draft and historical Flux references.

Existing Flux requestPipeline and responsePipeline fields retain their
legacy string meaning; optional requestPipelineRevision and
responsePipelineRevision pin exact typed published revisions. Internal
Flux persistence validates existence and direction of pins within the
write transaction. Legacy unversioned references remain readable and never
resolve to a new typed plan automatically. No Flux with a pipeline can be
activated by today's runtime. Management registry operations, authenticated
attachment editing and production execution are later phases.

## 6C — Execution

Compile creates an immutable, detached plan; registry reads can recompile
exact published revisions after restart. Core owns one shared processing
engine with a 64 MiB aggregate working-buffer reservation budget. Execute
accepts a caller-owned, already-bounded byte slice, checks direction and
input/intermediate/output limits, reserves capacity before copying, checks
context/deadline between fixed steps and returns either a detached result
or a stable error. It clears its working copy on failure and releases
reservations on every exit. The caller owns input and successful output
and must separately account for them and enforce I/O deadlines. There are
no asynchronous callbacks or external dependencies. Later expanding
operations must implement explicit bounded allocation and account for all
scratch memory; this checkpoint makes no general-purpose heap guarantee.

The engine is not wired into HTTP traffic yet. Runtime availability and
authorization semantics remain unchanged. No registry mutation endpoint
or production cryptographic keys are available at this checkpoint.

## Verification

Run both existing workflows. Processing unit tests cover strict decode,
immutable plans, limits, cancellation, concurrency and cleanup. Store tests
cover stale edits, publication, historical revision pins, rejection of
missing/incompatible pins, restart and schema-11 migration preserving
legacy records. Native CI includes the final Stage 5 schema-11 commit as
an additional baseline for genuine migration, alongside historical
baselines. Actual LXC acceptance remains separate.
