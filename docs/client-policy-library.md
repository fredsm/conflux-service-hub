# Client authentication and reusable access policies

Schema 27 separates client identity, credential ownership and authorization:

- A client owns one or more independently expiring/revocable bearer tokens, mTLS enrollments or SSH public keys. Credentials cannot be moved to another client and do not specify permissions.
- An access policy is an independent, revisioned collection of exact resource/action rules, optional method conditions and an enabled flag. Multiple clients may use the same policy; each client may reference multiple policies.
- Authentication identifies the client. Runtime authorization evaluates its current enabled policy assignments. No match is denied; any matching deny overrides all allows. Listener/route, certificate trust, storage/share, egress and service-specific resource fences remain separate requirements.
- Create or edit policies under **Security → Access policies** with resource, effect, permission and method controls. Assign or remove them under **Security → Clients → Manage policies**. An assigned policy cannot be deleted. Issue credentials under **Security → Credentials** or from the client details. Credentials do not carry a read/write mode.
- API: PUT /management/v1/policies/{id} creates or revises a policy; PUT and DELETE /management/v1/clients/{id}/policies/{policy} establish and remove references. Client responses include policy_ids. Policy responses include assigned_clients. Mutations use the existing CSRF, recent-authentication and audit controls.

## Upgrade and testing

The independent migrator creates the two new policy tables without modifying prior rows; existing administrator, Flux, and platform data are preserved. Old client-owned policy rows are not active, and legacy scoped credentials are not accepted. Reissue credentials and assign newly created policies before service access. This is an intentional clean authorization model, not a compatibility translation. Existing certificate/trust-profile design is unchanged.

The new model is common to management bearer access, HTTP ingress (including HTTP/3), mTLS, TCP and forward proxy, HTTPS file service, WebDAV and SFTP. Independent authorization of remote agents, Vault grants, storage share grants, and egress rules is outside the machine credential scope redesign.
