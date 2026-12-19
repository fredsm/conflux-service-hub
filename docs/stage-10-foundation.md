# Stage 10A–10C — Software Management foundation

Schema 17 is additive. Existing Fluxes, revisions, workers, storage, Vault,
listeners, and the independent CONFLUX Update Manager are unchanged. Software
Management is a separate control-plane subsystem, not an executable Flux.
No provider requests, downloads, background jobs, publication, external
installation, systemd operations, or new listener are enabled.

## 10A — contracts

Registry providers are typed: github (owner/repository), manifest (HTTPS),
https (explicit HTTPS source), manual (no network). Endpoints cannot contain
user information, queries, fragments, or literal control characters. This
does not constitute runtime egress authorization; the next checkpoint must
compile destination, DNS, certificate and redirect policy. Metadata must not
contain secrets. GitHub credentials are optional pinned api-token references;
the initial generic HTTPS authentication contract uses the same token type.
No arbitrary headers or command strings are accepted.

A software definition pins a registry revision, stable/prerelease/exact
selection, and a trust policy (retain-only, independently pinned SHA-256,
or signed manifest with a pinned verification-key). These policies are
desired metadata and do not establish verification evidence, trust approval,
or permission to install. Linux amd64 and arm64 are initial platform contracts.
Release, artifact, job, and deployment types reserve distinct identities,
including digest-backed installation and opaque host-provisioned target IDs.

## 10B — schema 17

Registry and software heads and immutable revisions are transactional.
New writes require current registry pins; old revisions remain readable.
There are finite registry/definition/revision limits. The migration also
creates empty constrained release, artifact, verification, publication,
deployment, observation, retention, job, and operation tables. Trust policies
are stored within software definition revisions. Later phases own the actual
state transitions and capacity accounting; these tables are not a runtime.
Binary contents and secret values do not enter the database. Historical
credential/key references prevent deletion of referenced Vault material.

The independently installed updater must support schema 17 and its migration
before a signed Stage 10 release is activated. Existing updater binary
replacement and unit configuration remain root-controlled maintenance;
never restore a previous database automatically over new writes.

## 10C — management boundary

Authenticated HTTPS human API, under /management/v1/software:

- GET registries and definitions (bounded pagination), /{id}, and
  /{id}/revisions/{revision}
- PUT registries/{id} or definitions/{id}: definition plus expected_revision
  (0 creates, a matching existing revision updates)
- PUT registries/{id}/credential-grant: registry_revision plus allow
  (true grants current enabled registry revision, false revokes that revision)

Metadata reads are available to the built-in read roles. Registry/definition
writes require administrator, CSRF and recent authentication, rechecked inside
the database transaction. Grant/revoke requires software trust and Vault
permissions (administrator/security administrator), recent authentication,
exact credential pin and operation scope. Grants are records only, not
secret resolution. A grant cannot act as a Flux grant. Record rotation or
registry edits require a new grant. Revocation may address historical
revisions. Metadata mutations and grants are audited without token values.
Future acquisition, publication, deployment and rollback permissions are not
assigned to any role or exposed by handlers. No console editor until 10V.

## Remaining checkpoints

10D–10F release providers; 10G–10I secure acquisition and verification;
10J–10L repository/distribution; 10M–10O deployment targets and installation
adapters; 10P–10R lifecycle/health/rollback; 10S–10U automation/security/
observability; 10V–10X typed console, native integration and acceptance.
Third-party applications will not run as Core workers or via the independent
self-updater. Privileged deployment requires a separate opt-in, narrowly
scoped agent with host-provisioned targets, a separate OS account per app
and independently checked artifact trust. Existing Core, Nginx and updater
deployment topology is unchanged. Both Foundation and Native CI must pass.
