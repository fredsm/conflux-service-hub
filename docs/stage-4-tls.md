# Stage 4D–4F: Certificate and trust profile foundation

This checkpoint manages and validates TLS configuration. It does not yet
bind service sockets, accept mTLS clients, originate TLS to upstreams, or
switch live TLS contexts. Those are Stage 4G onward.

## 4D — Typed trust and certificate resources

The typed connectivity registry now supports:

* `trust`: mode `system`, `custom`, or `system-and-custom`. System trust
  is an explicit use of the OS CA store. Custom-only trust never falls
  back to system roots. A custom profile holds 1–8 version-pinned Vault
  `certificate` references containing PEM CA bundles (up to 16
  unique certificates per bundle / 128 in total).
* `certificate-profile`: one version-pinned Vault `tls-keypair` material
  reference, a trust profile ID, explicit `server` or `client` purpose,
  and for server profiles 1–16 expected canonical hostnames/IPs.
  Server SANs are checked; client identity mapping is Stage 4H.
* HTTPS listeners can reference a server certificate profile and
  optionally a client trust profile. HTTPS upstreams can reference a
  trust profile and optionally a client certificate profile. Plain HTTP
  cannot carry TLS references. The graph rejects missing, wrong-kind or
  wrong-purpose references, and blocks deletion of referenced profiles.

Existing configuration-only HTTPS listeners without certificates
remain valid metadata, but cannot be opened until a validated server
certificate is associated in the live-listener implementation.

## 4E — Vault material, custody and authorization

Use the existing Vault API to import CA bundles as type `certificate`
(the value is a JSON string containing PEM). Import a leaf-first
certificate chain and its unencrypted PEM private key as one type
`tls-keypair` record:

    {"id":"edge-keypair","name":"Edge certificate and key","type":"tls-keypair","value":{"certificate_pem":"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n","private_key_pem":"-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"}}

The complete value is encrypted using Vault AES-GCM; both components
are kept together per version, never in the resource registry. PEM
material is restricted to the existing 64 KiB Vault value limit.
Use a protected client input stream; never put real private keys into
shell history, source code, resource names, or logs. The API never
returns secret values, usable keys, or ciphertext. Existing generic
certificate/private-key secret types are preserved for compatibility;
TLS identity profiles require the atomic keypair type.

TLS keypairs cannot be granted or resolved by arbitrary Flux clients.
Only the in-process typed TLS validator decrypts pinned material to
check it. Decrypted byte buffers are cleared when no longer needed as
a best effort; Go's parser and garbage collector do not promise
complete memory erasure. Vault enablement and expiry apply to all
pinned versions, and deletion of a referenced Vault record is blocked.

Administrators and Security Administrators may stage Vault values
under existing permissions; only Administrators may change connectivity
profiles. Operators and Security Administrators may view status
metadata, but cannot change profile pins. All mutations use existing
HTTPS, CSRF, recent-authentication, permission, revision, and audit gates.

## 4F — Validation and rotation

The validator rejects malformed PEM, mismatched keys, CA leaves for TLS
identities, non-CA custom anchors, wrong key usage, expired/not-yet-valid
certificates, weak or unsupported public keys/signatures, duplicate CA
material, unordered/incompatible certificate chains, unknown issuers,
and server hostname/SAN mismatches. Supported keys: RSA 2048–8192
bits with exponent >= 65537, ECDSA P-256/P-384/P-521 and Ed25519.
Modern signature algorithms only. TLS 1.2/1.3 listener settings and
peer verification are future Stage 4G–4I work. No online CRL/OCSP
validation, ACME issuance, certificate enrollment, or automatic
renewal is performed in this phase.

Example PUT /management/v1/connectivity/private-trust:

    {"expected_revision":0,"definition":{"id":"private-trust","name":"Private CA","kind":"trust","trust":{"mode":"custom","authorities":[{"ref":"vault://private-ca","version":1}]}}}

Example PUT /management/v1/connectivity/edge-certificate:

    {"expected_revision":0,"definition":{"id":"edge-certificate","name":"Edge certificate","kind":"certificate-profile","certificate":{"material":{"ref":"vault://edge-keypair","version":1},"trust_profile_id":"private-trust","usage":"server","names":["conflux.home"]}}}

Example HTTPS listener with server profile and desired mutual trust:

    {"expected_revision":0,"definition":{"id":"edge","name":"HTTPS listener","kind":"listener","listener":{"address":"0.0.0.0:9443","protocol":"https","certificate_profile_id":"edge-certificate","client_trust_profile_id":"private-trust"}}}

GET /management/v1/connectivity/{id}/tls-status returns a live
validation result for stored trust/certificate profiles, including
profile revision, valid flag and stable status code. Certificates
expose only SHA-256 leaf fingerprint, validity bounds and chain length;
trust reports mode and custom anchor count/earliest expiry.
Disabled, expired, unavailable or invalid material fails validation.
The result describes configuration, not a running/secure connection.

Rotation procedure:

1. Import a replacement keypair with the existing Vault rotate endpoint.
   This creates a new version, without modifying the profile.
2. PUT the certificate profile with its current configuration revision
   and the replacement material version. A mismatch, invalid issuer,
   purpose, name or validity leaves the old profile intact.
3. Review TLS status and fingerprint. Existing version pins can be
   restored through another explicitly validated revision update.
4. For CA rotation, stage an overlapping CA bundle (old + new) and update
   the trust pin, rotate dependent identities, then repin to a new-only
   bundle. Updating trust must validate every dependent certificate
   profile in the same transaction; a breaking trust edit is rejected.
5. Disabling a Vault material record immediately makes every profile
   referencing it fail validation. Retiring unused material requires
   removing profile references first.

The rotation process does not promise live connection continuity; it
prepares the safe validation and atomic desired-state boundary for
future runtime snapshots. Trust cannot be edited to invalidate an
existing certificate profile; retire or repoint dependent profiles first.

Schema 9 marks compatibility with new typed TLS definitions and the
new Vault keypair type. Existing schema-8 definitions and Vault keys
are unchanged. Use the compatible independent updater; older schema-8
updaters reject schema-9 releases and previous binaries must not
open a newer database. A failed cross-schema activation still
requires explicit operator recovery.

Tests cover cryptographic key matching, trust chain/hostname/purpose
checks, expiration, version pins, overlap and failed rotation,
permission boundaries, redaction, reference deletion, schema-8
upgrade, and native HTTPS management smoke.

**Stage 4G–4I follow-up:** [secure transport and mTLS enrollment](stage-4-transport.md) implements the runtime TLS builders and client identity checks described here. Inbound client trust must now be custom-only. Production listener activation remains deferred.
