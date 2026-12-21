# Stage 12A–12C — Blueprint foundation

Schema 20 adds a configuration-only Blueprint registry and immutable revision
history. Existing Fluxes, drafts, listeners, workers, Vault and software
operations are unchanged. No deployment, resource creation, Git fetch,
agent, runtime activation or ownership transfer is enabled.

## 12A — Contracts

A JSON document has api_version "conflux/blueprint/v1alpha1", id, name,
optional description, parameters and resources, and 1–32 services. Each
service embeds a typed existing Flux definition and may declare depends_on
(template-local service IDs), parameters (parameter/target pairs), and
resources (named requirements). The Flux definition ID is a template-local
key, not an existing Flux claim. Existing typed settings validators apply;
unknown, opaque and unsupported Flux types are rejected.

Parameters have id, type (string, integer or boolean), required and
optional default. Required parameters omit defaults; optional parameters
require typed defaults. Targets are name, enabled, or settings.<existing
scalar key>; arbitrary expressions, scripts and recursive interpolation are
not supported. The template contains valid concrete settings; parameter
resolution and revalidation are 12D–12F. Named resource requirements have
id, kind and optional resource_id, referencing existing registry kinds;
they confer no access to resources and are resolved at deployment
preview. Dependencies must refer to unique declared service IDs and be
acyclic. Secret material is not a parameter type: use existing Vault
reference fields, never credentials in parameters, descriptions or static
content. Validation does not resolve or authorize Vault values.

Limits: 128 KiB document, 32 services, 64 parameters and named resources,
64 bindings per service, JSON depth 24, 128 stored blueprints and 128
immutable revisions per blueprint. No history pruning or delete operation
is enabled. JSON decoding rejects unknown and duplicate document fields.
Validation is structural, not a claim that resources exist, grants are
authorized or a service is deployable.

## 12B — Persistence

Migration 20 transactionally adds blueprints and blueprint_revisions, and
the Blueprint read/write permissions. Existing schema 19 data is not
rewritten. Revision 0 creates a new ID; updates require the exact current
revision and append immutable history. Storage writes recheck the current
human session, permission and recent authentication transactionally,
and audit the operation using identifiers only. Template-local IDs have
no effect on existing Fluxes. Durable deployment ownership is introduced
with deployment instantiation in 12F.

## 12C — Management API

All endpoints under /management/v1/blueprints use existing HTTPS human
sessions and explicit RBAC. Read permission is available to existing
human roles; write and validation are administrator-only. Mutations and
validation require CSRF and recent authentication.

- GET /blueprints?after=&limit= : paginated registry, deployment_available=false.
- GET /blueprints/{id} : current definition and revision.
- GET /blueprints/{id}/revisions?after=&limit= : paginated revision history.
- GET /blueprints/{id}/revisions/{revision} : immutable revision.
- PUT /blueprints/{id} : {definition, expected_revision}; 0 creates.
- POST /blueprints/validate : Blueprint document, structural validation only.

No UI, import/export workflow, parameter resolution, or activation endpoint
is introduced in this batch. Existing deployment authorization remains
unchanged. Next: 12D–12F import/export, resolution, deployment preview and
local instantiation with explicit ownership.

## Verification

Tests cover structural validation, cycles, unknown/duplicate fields,
parameter types, RBAC, CSRF, recent authentication, optimistic revisions,
historical snapshots, migration 19-to-20 and transaction rollback. Older
schema fixtures explicitly remove the schema-20 tables before resetting
their historical versions. Verify Go Foundation and Native Deployment CI
before continuing.
