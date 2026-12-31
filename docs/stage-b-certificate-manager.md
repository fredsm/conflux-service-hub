# Stage B — Central Certificate Manager

The Certificate Manager is a reusable security service independent of Flux
definitions or activation. CONFLUX listeners, upstreams and enrolled clients
remain independent consumers. External services can eventually use the same
manager. Certificate identity, peer trust and client authorization are distinct.
A certificate or trusted issuer alone never grants service access.

## B1–B3 checkpoint: inventory, imports and self-signed generation

- **Custody:** the certificate library is a filtered, paginated view of existing
  Vault `certificate` (public CA bundles) and `tls-keypair` (atomic chain
  and private key) records. No duplicated private key store or schema change
  (schema 27). Existing Vault encryption, version pins, reference checks,
  backup and keyring apply. The manager does not create trust profiles or
  enable listeners. Keypair grants to arbitrary Flux instances remain blocked.
- **Imports:** explicitly select CA bundle or TLS identity. CA bundles must
  contain current, supported CA certificates with signing constraints;
  private keys are prohibited. TLS identities require a matching key,
  ordered valid supplied chain links, current certificate validity,
  explicit server/client EKU and digital-signature usage, and SANs for
  server identities. Private key material is limited by the Vault's 64 KiB
  value limit. Existing generic Vault staging remains available and may
  contain older or unvalidated records; these cannot bypass runtime TLS
  validation. The manager reports their material status honestly.
- **Inspection:** on demand, inspect the current pinned Vault version;
  return only public metadata (subject, issuer, serial, SHA-256 fingerprint,
  validity, DNS/IP SANs, key/signature algorithms, usage, CA/self-signed).
  The list does not decrypt every record. Disabled/expired Vault records
  cannot be inspected through this API. A current material status means
  structural and date checks succeeded, not issuer trust or service
  authorization. Imported chains without an explicit trust profile are
  not verified against trust roots at import time.
- **Generation:** one non-CA server or client TLS identity per request,
  ECDSA P-256 and random positive 128-bit serial, 1–365 days, explicit
  single EKU. Server DNS/IP SANs are required, canonical and bounded;
  wildcard generation is deliberately excluded at this checkpoint.
  Client certificates have no server SANs. No private key is returned.
  Generation never enables trust, issues a CA, enrolls a client or starts
  a service. Self-signed leaf trust and external export are **not** yet
  available through the new manager; those are later checkpoints.
- **Authorization:** existing administrator / security-administrator Vault
  permission, human HTTPS sessions, CSRF and fresh authentication for
  creation, rechecked inside the atomic Vault write, and typed audit
  events without key/PEM payloads. No machine issuance endpoint is exposed.
  Like the existing Vault, memory clearing of byte buffers is best effort;
  immutable Go strings and parsed key objects cannot be guaranteed erased.

Management API (human only):

| Method | Route | Meaning |
|---|---|---|
| GET | /management/v1/certificates | Paginated typed metadata inventory |
| GET | /management/v1/certificates/{id} | Public metadata inspection |
| POST | /management/v1/certificates/import | Import validated CA PEM or TLS keypair |
| POST | /management/v1/certificates/self-signed | Generate single-purpose identity |

The new Security → Certificate manager screen provides imports, typed self-
signed creation and metadata inspection. Existing connectivity profiles and
credential enrollment remain unchanged.

## Remaining approved checkpoints

- B4: optional private CA custody and management. Introduce a distinct
  protected signing key type and issuance permission boundary; do not
  reuse a generic Flux-resolvable key. No automatic CA activation.
- B5: constrained server/client issuance, explicit serial tracking,
  certificate purpose, lifetime bounds and CA verification.
- B6: generate/import/sign CSRs with proof of possession, strict extension
  filtering, and no requirement to share external private keys.
- B7: expiration, renewal, rotation and revocation state; clearly distinguish
  local enforcement from external CRL/revocation consumers.
- B8: independent reusable trust profiles, explicit self-signed leaf trust
  and simplified material/version selectors.
- B9: internal listener, upstream, client credential and Flux integration,
  preserving live authorization, revision fencing and transport behavior.
- B10: authorized external certificate management and secure export;
  approval/issuance permissions are distinct from service access policies.
- B11: security negative tests, UI workflow and full regression validation.

Commit and verify CI at each checkpoint. Do not ship a signing API, broaden
trust automatically, or expose a private key during the foundation phase.
