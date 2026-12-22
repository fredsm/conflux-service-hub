# Stage 12S–12U — Leased remote work

The remote execution boundary is initially an explicitly approved, static, read-only Direct Handler replica. It is not a transparent Flux migration or an additional ingress listener. Existing embedded Fluxes remain unchanged. The Core supplies only the immutable static body (text or JSON, maximum 1024 bytes) and GET/HEAD methods. Secret references, resource references, policy references and processing pipelines are not accepted. No remote shell, subprocess, package installation, filesystem access, arbitrary HTTP headers or outbound service requests are provided.

A remote node must declare the embedded Direct Handler capability, enroll a scoped certificate and authenticate a heartbeat advertising heartbeat-v1 and static-direct-v1. Approval pins the exact node revision, certificate fingerprint and enabled source Flux revision. A recent authorized human session with both remote-agent and Flux write permissions is required. The assignment revision changes on modification or disable. At most four assignments per node and 128 overall can be retained. Assignment history is immutable.

## Management API

- GET /management/v1/topology/assignments
- PUT /management/v1/topology/assignments/{id}: definition and expected_revision (0 for creation). Definition fields: id, node_id, node_revision, fingerprint, flux_id, flux_revision, enabled.
- GET /management/v1/topology/assignments/{id}/revisions/{revision}
- POST /management/v1/topology/assignments/{id}/operations: id, assignment_id, assignment_revision, method (GET or HEAD). Returns an asynchronous operation receipt.
- GET /management/v1/topology/operations/{id}

The agent pulls the complete authorized replacement snapshot and at most one operation per authenticated heartbeat. Each grant is an in-memory lease for at most 30 seconds, measured from the agent's request initiation. A communication failure clears the supervisor; heartbeat reports are observations, not proof of connectivity. Core validates the current source, assignment, node and certificate on dispatch and result acceptance. Revocation, disablement, revision changes and credential expiration fence the assignment and suppress old results. An old lease cannot extend authorization after a delayed response. No additional remote listener is opened.

Operations expire after 60 seconds; dispatched operations are never automatically reissued, even after a lost reply. A caller-supplied ID makes queue retries idempotent while the receipt remains retained (up to 24 hours, subject to the bounded queue). One pending operation per assignment and 1024 retained operations overall limit resource consumption. Core checks the complete returned result against the approved static body, method and task identity. Transport is authenticated but remote observations cannot prove physical execution on uncompromised hardware.

Schema 26 adds assignments, assignment revisions and operation receipts. Standalone use needs no new listener or remote node. Git reconciliation and placement remain advisory for remote nodes; automatic failover, public routing, general Flux execution, typed console and signed agent deployment packages are not delivered by these three checkpoints.
