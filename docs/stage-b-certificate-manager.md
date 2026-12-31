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

## B4 checkpoint: private CA custody and management

- Optional local root CA generation: ECDSA P-256, positive random 128-bit
  serial, 1–3650 days (UI default 1825), self-signed, critical CA basic
  constraints with path length zero, certificate/CRL signing usage only.
  No subordinate issuers, TLS identity use, imported CA private keys, or
  issuance endpoints. A root's path length limits validated chains; it is
  not a hardware-enforced capability restriction.
- Protected `ca-keypair` Vault records use the existing authenticated
  encryption envelope, including the distinct type in its AAD. They are
  excluded from ordinary Vault and certificate inventories and cannot be
  created, rotated, deleted, re-enabled, granted to Fluxes or resolved by
  generic Vault calls. Existing trust/identity loaders accept different
  types, so creation never configures trust. The CA key is software-held
  (not HSM-backed); local administrator/host compromise and backups of both
  ciphertext and master keys remain within the existing Vault threat model.
- Schema 28 adds a dedicated human `management.certificate-authorities.write`
  permission for the administrator role only. The separate future issuance
  permission will be introduced when signing operations exist. Human
  session authorization and recent authentication are rechecked inside
  each write transaction; API mutations also require CSRF. No machine
  issuance endpoint is registered.
- The separate Security → Certificate authorities screen lists custody
  metadata, creates roots, inspects public certificate metadata, and
  retires with an expected revision. Retirement is one-way at this
  checkpoint, preserves the encrypted immutable signing key, and is not
  revocation or removal of external trust. Retired material is not
  decrypted for inspection. The signing/export workflows are still absent;
  "available" in the UI refers only to the custody record, not authorization
  to issue certificates.

| Method | Route | Meaning |
|---|---|---|
| GET | /management/v1/certificate-authorities | Paginated private CA inventory |
| GET | /management/v1/certificate-authorities/{id} | Public metadata inspection |
| POST | /management/v1/certificate-authorities | Create local root CA |
| POST | /management/v1/certificate-authorities/{id}/retire | Irreversible retirement |

## B5 checkpoint: managed server/client issuance

- A human administrator explicitly selects a non-retired managed CA and its
  expected revision, then chooses a single-purpose server or client identity.
  Dedicated `management.certificates.issue` permission is separate from
  `management.certificate-authorities.write` and Vault management; initially
  granted only to the administrator role, not delegated to security
  administrators, Fluxes or client credentials. Issuance requires recent
  authentication and CSRF and checks permission inside the write transaction.
- Generate a new P-256 leaf private key and positive random 128-bit serial.
  Server identities require 1–16 distinct canonical DNS/IP SANs; client
  identities have no server SANs. Only digital signature key usage and the
  one requested server/client EKU are allowed, no CA/subordinate or arbitrary
  extensions. Requested validity is 1–365 days (default 90); the entire leaf
  interval must fit the CA's validity. Only the one-minute backdate may be
  clamped; an overlong request fails instead of silently shortening it.
  Reject untrusted, wrong-type, unavailable, expired and retired issuers.
  Verify the resulting leaf-first chain against exactly the selected root
  and validate usage and every requested server name before committing.
- Schema 29 adds the `certificate_issuances` table (immutable certificate
  and issuer version pins, issuer and leaf fingerprints, serial, purpose,
  and issuance/validity dates). The unique issuer-fingerprint/serial and
  leaf fingerprint constraints prevent duplicate records. The leaf keypair,
  ledger and audit commit in one transaction or none do. Issuing and
  retiring serialize; no signing may occur after retirement commits.
  Inspecting the certificate shows its issuance metadata and checks it
  against the stored public chain without loading the CA key.
- Issued identities use existing `tls-keypair` custody and appear in
  Certificate manager. Ordinary Vault rotations/deletions of issued
  identities are blocked until B7 implements managed lifecycle; metadata
  edits and local disabling are still allowed and do not constitute
  certificate revocation. CA retirement stops new issuance, not existing
  peer trust. No automatic trust profile, client enrollment, service
  activation, private key export, CSR or external signing endpoint.
- Security → Certificate authorities → Issue certificate uses the explicitly
  selected row; the result presents the public serial and fingerprint.
  Security → Certificate manager → Inspect shows the issuer and purpose.

| Method | Route | Meaning |
|---|---|---|
| POST | /management/v1/certificate-authorities/{id}/issue | Issue a managed single-purpose identity |
| GET | /management/v1/certificates/{id} | Includes immutable issuance metadata when applicable |

## B6 checkpoint: CSR generation, import and signing

- Two distinct pending-request workflows in Security → Certificate requests:
  Generate creates a fresh local P-256 key encrypted in Vault and returns
  only its public PKCS#10 CSR. Import accepts only the public CSR from an
  external device; no private key field is accepted. The external device
  must generate and retain the key itself. Operators review subject,
  purpose, verified DNS/IP names, public key algorithm, custody and CSR
  SHA-256 before explicitly selecting an issuing CA.
- Requests must be exactly one bounded (16 KiB) PEM CERTIFICATE REQUEST,
  supported modern public key and signature algorithm, valid PKCS#10
  proof of possession. Initial strict policy accepts one common name and
  only DNS/IP SAN extension requests; rejects unrelated subject fields,
  challenge attributes, requested KU/EKU/basic constraints, unknown or
  duplicate extensions, non-DNS/IP SANs, wildcards and extra PEM blocks.
  Purpose is explicitly selected and must match the SAN policy. The
  certificate is reconstructed from the validated names and selected
  purpose; arbitrary extensions are never copied. The B5 issuer, expiry,
  chain verification and serial uniqueness constraints apply.
- Dedicated `csr-request` custody is isolated from generic Vault CRUD and
  Flux resolution. Locally generated pending keys are checked against
  the CSR public key. A successful sign consumes the pending version
  and atomically changes the same ID to a version-2 `tls-keypair` (managed
  key) or `issued-public` (public certificate chain only). The latter
  cannot serve as a TLS identity, trust bundle, or generic Vault grant.
  Failed signing rolls back all writes, preserving the original request.
  Cancellation removes pending ciphertext transactionally; backups/WAL
  may retain encrypted historical bytes, not a guaranteed secure erase.
- Schema 30 adds a companion CSR issuance table rather than changing
  existing schema-29 ledger rows. The exact reviewed CSR fingerprint,
  custody type and certificate version are pinned to the immutable
  issuance ledger; sign/cancel require expected revision and fingerprint
  to fence stale/reused IDs. Audit and signing material changes commit
  together. Human administrator issuance permission, fresh authentication,
  CSRF and explicit CA revision are required; no machine signing endpoint.
- Signed results contain only their public leaf-first certificate chain
  and metadata, retrievable via a dedicated human public-chain endpoint
  after successful issuance, including after issuer retirement. Managed
  pending keys never leave Vault; imported CSR keys never enter Conflux.
  Completion with certificates issued by an external CA against a local
  pending CSR is not yet supported. This checkpoint signs with managed
  Conflux CAs; external-CA completion/export and machine integration
  remain future work. No automatic trust, enrollment, or service activation.

| Method | Route | Meaning |
|---|---|---|
| GET | /management/v1/certificate-requests | Paginated pending requests |
| GET | /management/v1/certificate-requests/{id} | Review public CSR and verified metadata |
| POST | /management/v1/certificate-requests/generate | Generate local key and public CSR |
| POST | /management/v1/certificate-requests/import | Import external public CSR |
| POST | /management/v1/certificate-requests/{id}/sign | Select CA and sign reviewed CSR |
| POST | /management/v1/certificate-requests/{id}/cancel | Cancel pending request |
| GET | /management/v1/certificates/{id}/public-chain | Retrieve CSR-issued public certificate chain |

## Remaining approved checkpoints
- B7: expiration, renewal, rotation and revocation state; clearly distinguish
  local enforcement from external CRL/revocation consumers.
- B8: independent reusable trust profiles, explicit self-signed leaf trust
  and simplified material/version selectors.
- B9: internal listener, upstream, client credential and Flux integration,
  preserving live authorization, revision fencing and transport behavior.
- B10: authorized external certificate management and secure export;
  approval/issuance permissions are distinct from service access policies.
- B11: security negative tests, UI workflow and full regression validation.

Commit and verify CI at each checkpoint. Keep signing human-only until the
explicitly authorized external workflow, never broaden trust automatically,
and never expose CA private keys through management APIs.
