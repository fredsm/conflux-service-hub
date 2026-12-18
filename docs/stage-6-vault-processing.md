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

The pipeline builder, typed key/grant UI and final end-to-end native
acceptance remain 6P–6R.
Until that builder is available, use the protected APIs for keyed pipeline
and Flux configuration rather than editing their key references through
the interim Stage 6I Flux editor.
