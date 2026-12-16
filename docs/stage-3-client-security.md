# Stage 3G–3I: Client identities, credentials and access policies

Machine identities are distinct from human users, Flux identities and
internal principals. Example clients include CALLISTO, backup automation,
monitoring tools and service-to-service callers. Client identities are
created disabled and can be enabled or disabled independently. Disabling
revokes all existing credentials; re-enabling does not resurrect them.

The human Administrator and Security Administrator roles can manage clients
and policies. Mutations require HTTPS, a valid human session, CSRF and recent
authentication. Store mutations revalidate those permissions transactionally.
The management listener is still loopback only. Machine credentials cannot
use human account, session, policy, Vault or administration endpoints.

## Credentials

- Issuance returns a `cfx1_` prefixed random 256-bit bearer token exactly once.
- Only a domain-separated SHA-256 verifier is stored; metadata views and
  audit records never include the raw token or verifier.
- Tokens require explicit resource/action scopes and a finite expiration.
  Default validity is 30 days; valid range is 60 seconds to 365 days.
- Up to 16 simultaneously active credentials per client, for staged rotation.
  Rotate preserves existing scopes; optionally revoke the old credential in
  the same transaction. Otherwise revoke the old token after the client
  has switched.
- Credential and client last authorized use are persisted, throttled to
  one write per credential per minute. Expiration, identity enablement,
  revocation, scope and policy are checked live on every admission.
- Management machine authentication is limited to 120 attempts per peer
  and 600 globally per fixed minute; forwarded peer headers are ignored.
  This is separate from the password hashing limiter, and future data-plane
  routes will have purpose-specific limits.

Use HTTPS and the Authorization: Bearer header. Never send tokens in URLs.
Mixed human cookies and bearer credentials, duplicates and HTTP are rejected.
Credential values are not recoverable; issue a replacement if lost.

## Policy model

The engine evaluates exact resource/action pairs, optional HTTP method
conditions and a client binding. No wildcard matching or arbitrary code.
The decision is order-independent: a matching deny overrides any allow,
and no matching allow means deny. A token's scope is a separate mandatory
gate: policies cannot increase that credential's originally issued scopes.
Invalid policy definitions fail closed. Policy edits use expected revisions
to reject stale changes; enabled policies are read from the database at
request admission, not cached indefinitely.

Current enforceable management scopes:

| Resource | Action | Route |
|---|---|---|
| management:system | read | GET /management/v1/system |
| management:library | read | GET /management/v1/library |
| management:fluxes | read | GET /management/v1/fluxes |
| management:events | read | GET /management/v1/events |

HEAD is subject to its own method condition. Future service scopes are
flux:<id> and resource:<id>, with read, write or invoke actions. They can
be configured and simulated now; actual network admission is not implemented
until Stages 4–5. Certificate identities/mTLS are Stage 4.

Example token scopes:

    [{"resource":"flux:maps","action":"read"}]

Example policy body for PUT /management/v1/policies/callisto-maps:

    {
      "client_id":"callisto",
      "enabled":true,
      "expected_revision":0,
      "name":"CALLISTO map access",
      "rules":[
        {"effect":"allow","resource":"flux:maps","action":"read","methods":["GET","HEAD"]}
      ]
    }

Policies are bounded to 64 per client and 128 rules per policy; credentials
have up to 64 distinct scopes. Disabled/unbound legacy policies are not
evaluated. For simulation submit resource, action and method alongside
client_id and optionally credential_id. The returned reason identifies
the decisive gate; credential_checked=false explicitly indicates that
only identity and policy were evaluated, not a particular token.

## Management API

All paths below are under /management/v1. Lists support limit and after.
All mutations take JSON where applicable and require X-CSRF-Token.

| Method | Path | Purpose |
|---|---|---|
| GET | /clients | Client listing |
| POST | /clients | Create id, name, description (disabled) |
| GET | /clients/{id} | Metadata |
| PATCH | /clients/{id} | name, description, enabled |
| GET | /clients/{id}/credentials | Credential metadata only |
| POST | /clients/{id}/credentials | label, scopes, expires_in_seconds |
| POST | /clients/{id}/credentials/{credential}/rotate | expires_in_seconds, revoke_previous |
| DELETE | /clients/{id}/credentials/{credential} | Revoke |
| GET | /policies | List |
| GET | /policies/{id} | Definition and revision |
| PUT | /policies/{id} | Create (expected_revision=0) or update |
| DELETE | /policies/{id}?expected_revision=N | Delete |
| POST | /policies/simulate | Evaluate a hypothetical access request |

Successful security mutations and audit metadata commit together. Known
active credentials denied by scope or policy generate a client access denial
audit; invalid/expired/revoked tokens are rejected without recording raw
credentials. Successful request admission is reflected in last-use metadata,
not a separate audit row for every request. The management UI remains a
temporary sign-in page until 3N–3P.

## Migration

Schema 6 adds identity metadata, credential scopes and lifetimes, policy
bindings and indexes. Existing human sessions remain intact. Old schema-4/5
placeholder client credentials are invalidated and unbound policies remain
disabled. The independent updater must support schema 6 before activation.
It previews migration on a disposable backup and never automatically
restores an older database after a cross-schema failure.
