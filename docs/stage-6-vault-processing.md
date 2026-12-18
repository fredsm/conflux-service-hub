# Stage 6M–6O — Vault-backed processing and management

## 6M — Key authorization and lifecycle

Schema 13 adds two tables: explicit per-record, per-Flux, per-operation
crypto grants, and a durable AES-GCM encryption-use ledger. Existing tables,
Vault records, pipeline revisions and grants are retained. The updater's
existing schema migration/backup/no-unsafe-downgrade path applies.

Vault record types for payload cryptography:

| Kind | JSON value | Operations |
|---|---|---|
| encryption-key | Base64 string, 32 bytes | encrypt, decrypt |
| mac-key | Base64 string, 32–64 bytes | mac, verify-mac |
| signing-key | Base64 string, 32-byte Ed25519 seed | sign |
| verification-key | Base64 string, 32-byte Ed25519 public key | verify-signature |

Keys must be independently generated random material, never passwords,
Vault master keys, TLS or release signing keys. A normal Vault grant is
necessary but not sufficient: security administrators grant each permitted
operation explicitly. Revoking the normal grant also removes all operation
grants for that pair. Revocation, disabled or expired records and version
changes are rechecked at each operation, including already-running Fluxes.
Only the current, explicitly pinned key version can be used; rotation
requires publishing a new pipeline revision and activating a new Flux
revision. Old ciphertext must be migrated before retiring its key; there is
no historical-key decryption fallback. Published/draft pipeline references
also prevent deleting and reusing a key ID. Generic Vault Resolve will
not export payload cryptographic keys.

Encryption reserves one durable use before returning output. The limit is
1,048,576 operations per AES key fingerprint across aliases and versions,
retained even after record deletion. The ledger is separate from pruned
audit events. Do not reuse these keys across independent hubs, and rotate
keys after restoring an older database snapshot. This ledger is local,
not a distributed nonce-coordination service.

## 6N — Executable keyed pipeline steps

Example step:

```json
{"id":"protect","operation":"encrypt","crypto":{
  "algorithm":"aes-256-gcm","key_ref":"vault://payload-key",
  "key_version":1,"aad":"application-v1"
}}
```

All keyed operations produce byte output; decode/encode steps may be
composed around them. Encrypt is nonce || ciphertext || tag (AES-256-GCM).
Decrypt requires bytes and the same configured AAD. MAC prefixes the
payload with the full HMAC-SHA-256 or HMAC-SHA-512 tag; verify-mac checks
that tag and returns the payload only on success. Sign prefixes the payload
with the 64-byte Ed25519 signature; verify-signature verifies and removes it.
Use the corresponding algorithm identifier. MAC and signatures accept no
AAD. These are raw byte formats, not JWS, JWE, or replay protection.

Attach an exact published pipeline revision to an HTTP Proxy, API Relay,
Direct Handler or Transform Flux. Declare the exact union of pipeline key
references and any upstream credential in secretRefs. The compiled pipeline
cannot resolve arbitrary secrets. During an admitted request the scoped
executor checks the live desired Flux revision, selected direction and
pipeline revision, exact step, current typed Vault record/version and both
grants in one serialized transaction. Key bytes stay in the Vault adapter;
only bounded output is returned after successful commit. Authentication
failures return fixed processing errors, no plaintext or key information.
Grant failures return service unavailable. Existing streaming incompatibility,
limits, timeouts, route/policy checks and redaction remain enforced.

## 6O — Protected management API

The existing human session and FluxRead/FluxWrite permissions apply.
Mutations require CSRF and recent reauthentication, with transactional
authorization and metadata-only audit events. Definitions contain references,
not keys; static literals and AAD are not secret-storage mechanisms.

| Method | Path (under /management/v1) |
|---|---|
| GET | /pipeline-operations |
| GET | /pipelines |
| GET | /pipelines/{id}/history |
| GET | /pipelines/{id}/revisions/{revision} |
| GET | /pipelines/{id}/revisions/{revision}/consumers |
| GET | /pipeline-drafts |
| GET, PUT, DELETE | /pipeline-drafts/{id} |
| POST | /pipeline-drafts/{id}/validate |
| POST | /pipeline-drafts/{id}/publish |

PUT accepts definition, base_revision and expected_token. Validate and
publish accept token; DELETE uses If-Match. Published revisions remain
immutable. Lists/history use limit and after; consumers is a bounded sample,
not a deletion authorization check. Validation compiles the draft and
checks key metadata only; there is no arbitrary management crypto execution
or key-read endpoint.

VaultWrite-protected operation grants:

* GET /vault/{id}/crypto-grants
* PUT /vault/{id}/crypto-grants/{flux}/{operation}
* DELETE /vault/{id}/crypto-grants/{flux}/{operation}

## 6P–6R — Management workflow and acceptance

1. In **Vault**, create a typed payload key with independently generated
   canonical Base64 material. Grant the intended Flux ordinary access, then
   grant each specific cryptographic operation in **Versions & grants**.
   The UI never displays key values or resolves keys.
2. In **Pipelines**, create a draft, choose directions and formats, configure
   limits, add/reorder steps and set typed operation parameters. JSON mapping
   and validation rule arrays and condition literals use JSON editors with
   exact numeric serialization. Save, validate, and publish an immutable
   revision. History displays the definition and a bounded consumer sample.
3. In **Fluxes**, choose request/direct and response pipeline IDs and pin
   explicit published revisions. The typed HTTP and direct editors derive
   the exact required Vault references from those pinned definitions;
   ordinary upstream authentication remains separate. Configure direct
   mode, methods and bounds or an HTTP upstream, and disable streaming if
   attaching processing. Validate and activate normally. Configure a
   service listener, route, client scope and policy as before.
4. To change processing, publish a new pipeline revision, then activate a
   new Flux revision with the new pin. No existing pin changes automatically.
   For key rotation, plan the migration first; historical key fallback is
   deliberately not supported.

Stage 6R adds tests to the normal Foundation and Native Deployment workflows:
browser pipeline draft/validation/publication/history and read-only navigation,
exact-number serialization and reference-union tests, and native HTTPS
AES-GCM encryption/decryption through separate admitted Transform Fluxes.
The native acceptance also checks tampering, live operation-grant revocation
and restoration, management/service-plane separation and recovery of pins
and decryption after a failed signed update rollback.

Schema remains 13. No deployment components, public management endpoints, or
runtime scripting capabilities are added by this UI batch. The declarative
operator catalog is limited to the implemented operations; arbitrary scripts,
JWS/JWE and distributed key/nonce coordination remain outside Stage 6.
