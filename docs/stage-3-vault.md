# Stage 3J–3L: Vault foundation

Vault stores typed JSON secret values encrypted with AES-256-GCM and a fresh random nonce per version. Associated data binds the record ID, type, record version and key version. Metadata is intentionally not encrypted: never put credentials in names, descriptions or tags. SQLite receives ciphertext only.

## Key custody and recovery (3J)

The daemon creates its first 32-byte master key in a private 0700 directory beside the database (default `<database>.vault-keys`, files 0600). The database registers only key fingerprints and versions. Startup and readiness fail on missing, mismatched or insecure registered key files. Never replace a missing key with a new key. Upgrade from schema 6 requires an empty placeholder Vault table; otherwise migration refuses to guess legacy key material.

For the native installation, stop the service, and run the following as the service account (root can use runuser):

    systemctl stop conflux
    runuser -u conflux -- /opt/conflux/current/conflux -database /var/lib/conflux/conflux.db -vault-check
    runuser -u conflux -- /opt/conflux/current/conflux -database /var/lib/conflux/conflux.db -vault-rotate-key
    systemctl start conflux

Only new record versions use the new active key. Previous keys remain required to read historical versions and current records not yet rotated. There is no key retirement or bulk re-encryption operation yet. No key is exported through the API. Back up the entire key directory separately from the database, using encrypted offline storage and restricted access; preserve owner and modes. Take coordinated backups while stopped, and after every key rotation. Restore the database and its corresponding keys together. The updater's SQLite snapshot does not contain master keys; keys persist outside release directories. An alternative directory can be set with `-vault-key-dir` on every invocation. The key directory's parent must already exist and be trusted.

## Records and authorization (3K–3L)

Management endpoints under `/management/v1/vault` require administrator or security-administrator sessions. Mutations require CSRF and recent password authentication. List, detail, status, version history and grants expose metadata only. Create with ID, type, name and value; optional description, tags, expires_at (Unix seconds). Types: password, api-key, api-token, username-password (object), private-key, certificate, encryption-key (base64 32 bytes), generic (string), secret-json (object/array). Secret values are at most 64 KiB in JSON encoding. Update metadata via PATCH, rotate value via POST /{id}/rotate. Both require expected_revision. Set expires_at to 0 to clear expiration. Disable and revoke all grants before DELETE /{id}?expected_revision=N. Desired Flux, draft or revision references prevent deletion; historical ciphertext is removed only when the record is deleted (not guaranteed secure erasure of backups or disk blocks).

Grant a specific Flux ID via PUT /{id}/grants/{flux}, revoke via DELETE on the same route. A grant alone cannot resolve a secret: the trusted internal Flux principal must have a persisted enabled definition with the exact reference in its secretRefs list (e.g. ["vault://upstream"]). Expiration, disable and revocation apply on each resolution. Resolution returns JSON bytes only to trusted in-process callers; clear the returned bytes after use. No reveal endpoint, worker IPC, network delivery, policy interpolation or service-specific secret injection is enabled yet. The existing runtime deliberately refuses secret-dependent activation until service delivery is implemented. Audit events record structured identifiers and actions, not values.

Stage 4D–4F adds the atomic `tls-keypair` type for certificate-chain/private-key PEM JSON. TLS identities are validated using explicit version-pinned [certificate and trust profiles](stage-4-tls.md); no Flux grant or general secret resolution is permitted for this type. Profile references prevent deletion of pinned Vault material.
