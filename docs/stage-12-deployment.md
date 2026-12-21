# Stage 12D–12F — Local Blueprint deployments

Schema 21 adds blueprint_deployments, blueprint_deployment_revisions and
blueprint_flux_owners. Stage 12A–C definitions and history are unchanged.

## 12D — portable documents and resolution

Import is a normal authorized Blueprint write with expected_revision. Export
returns an immutable revision's original document. A resolve request contains
id (deployment ID), blueprint_id, blueprint_revision, parameters and resources.
An omitted optional parameter uses its typed default; missing required,
unknown or incorrectly typed values fail. Resource values select an existing
registry ID (or the declared default). Resolve generates Flux IDs as
deployment-id + "-" + template-local service ID; the resulting ID must fit
63 characters. A resource slot listed by a service replaces exact matching
resource references and corresponding typed HTTP upstream, CDN source/cache,
file share or network listener/endpoint/policy fields. Pipeline and policy
references may also use named slots; the existing revision pins must remain
valid. Other named requirements are validated as requirements only.
No generic text interpolation, secret substitution or resource creation
occurs. Network listener mappings and Vault grants must be provisioned for
the generated Flux identity in advance. The final typed Flux is validated
again, and dependency order is deterministic.

## 12E — preview

POST /management/v1/blueprint-deployments/preview accepts the resolve request.
The existing metadata validators and desired-state write gates run in one
transaction, including capacity and collision checks. All simulated writes
are rolled back before the plan is returned. No sockets, filesystem access,
secret resolution or runtime activation occurs. The plan includes exact
resolved input, Flux definitions, resource and dependency metadata pins,
and a SHA-256 token over the canonical plan. It is not a bearer credential.
Named resource kinds, managed profiles, linked storage, pinned pipeline,
worker group and Vault metadata are checked; current grants are revalidated.
Preview cannot promise host resources or runtime availability at activation.

## 12F — local instantiation

POST /management/v1/blueprint-deployments/{id}/instantiate accepts
{request, token}. Recent administrator authentication, CSRF and both
BlueprintWrite and FluxWrite permissions are required. The orchestrator
reuses ordinary Flux validation, then the store recomputes the preview
in a single transaction. A changed token, missing dependency, stale plan,
existing Flux/draft/deployment or capacity violation blocks deployment.
All desired Fluxes at revision 1, deployment revision 1, exclusive ownership
and audit are committed atomically or none are committed. A deployment is
create-only: no silent adoption, update, removal or reconciliation. Runtime
application follows through the existing orchestrator; it is not atomic.
The dependency graph orders initial apply attempts, not readiness or health
gates. Worker group scheduling and recovery on restart retain existing
semantics. Partial runtime failures return HTTP 202 and failed Flux IDs;
durable desired state is retained for observation. Stage 12J–L adds coordinated
change plans and deployment recovery.

Ordinary Flux mutation, rollback, draft creation and enabling reject owned
Fluxes. The existing disable endpoint permits an exact disable-only transition
with ordinary Flux permissions as a safety stop; ownership and deployment
snapshot remain intact. Manual re-enable remains blocked. No agent or Git
integration is enabled.

GET /management/v1/blueprint-deployments, /{id}, /{id}/revisions/{revision}
expose deployment snapshots. GET /management/v1/fluxes/{id}/blueprint-owner
shows ownership. POST /management/v1/blueprints/import accepts
{definition,expected_revision}; GET /management/v1/blueprints/{id}/revisions/{revision}/export
returns a portable document. Limit: 128 deployments, 512 KiB plan, 256
dependency pins, and deployment lists capped at 20 entries per page.

Both CI workflows must pass. Tests cover deterministic resolution,
parameter and resource binding, preview rollback, stale dependencies,
ownership, disable-only safety, and schema migration/rollback.
