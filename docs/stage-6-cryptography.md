# Stage 6J-6L — Cryptographic foundation

Schema 12 remains unchanged. This checkpoint introduces bounded payload
cryptography using Go's standard-library implementations, distinct from the
existing Vault record encryption and release signing code. There are no new
external dependencies or management endpoints.

## 6J — Cryptographic contracts and hashing

The executable pipeline catalog now includes the unkeyed `hash` operation.
For example, a direct Transform Flux can attach a published revision of:

```json
{
  "apiVersion": "conflux/pipeline/v1alpha1",
  "id": "sha256-digest",
  "name": "SHA-256 digest",
  "directions": ["direct", "request", "response"],
  "input_format": "bytes",
  "output_format": "text",
  "limits": {
    "input_bytes": 1048576,
    "intermediate_bytes": 1048576,
    "output_bytes": 128,
    "duration_millis": 1000
  },
  "steps": [
    {"id": "digest", "operation": "hash",
     "hash": {"algorithm": "sha256", "encoding": "hex"}}
  ]
}
```

Algorithms: `sha256` and `sha512`. Encodings: `raw` (bytes), `hex`
(lowercase text) and `base64` (standard padded text). Hashes cover the exact
current payload bytes, including JSON whitespace; they do not canonicalize
JSON. Hashes are not encryption, password storage or message authentication.
The compiler rejects unexpected fields, keyed algorithms, conditional hash
steps and incompatible output formats. Existing pipeline bounds, deadline,
memory reservation, immutable revision pins and endpoint admission apply.
No streaming hashing is enabled.

## 6K — Authenticated encryption

The internal `payloadcrypto` package implements AES-256-GCM with a dedicated
32-byte key and a randomly generated 12-byte nonce. The interoperable binary
representation is nonce || ciphertext || 16-byte authentication tag. Optional
associated data (up to 4096 bytes) must match on decryption; it is not included
in the output. Payload/envelope bytes are limited to 8 MiB, including the
28-byte expansion on encryption. No plaintext is returned on authentication
failure. The caller supplies a key, never the nonce.

This is a primitive, not yet a service protocol: it has no key identifier,
version, rotation state or replay protection. Before runtime integration,
the Vault layer must authorize the specific key/use per Flux and enforce a
conservative per-key usage/rotation policy (never exceed 2^32 encryption
operations with independently random 96-bit nonces under one key).

## 6L — Authentication and signatures

The same internal package implements HMAC-SHA-256 and HMAC-SHA-512 with
dedicated random key material (32-64 bytes), full-length detached tags and
constant-time tag comparison. It implements Ed25519 detached signatures
over exact message bytes, with a 32-byte private seed for signing, 32-byte
public key for verification, and 64-byte signature. No prehash, arbitrary
algorithm selection, private-key format guessing, weak digest or password
derivation is included.

Keyed primitives are intentionally not executable pipeline operations,
not management API actions and not exposed to clients. A trusted caller
must manage its key buffers and authorization. Local temporary buffers are
cleared where possible, but Go does not guarantee complete memory erasure.
Neither a hash nor a verified MAC/signature provides replay protection by
itself. Vault master keys, TLS keys and updater signing keys must not be
repurposed as payload keys.

## Verification and next gate

Tests cover SHA/HMAC vectors, AES-GCM known-answer and independent
standard-library interoperability, Ed25519 RFC 8032 vector, wrong keys,
modified payloads/tags/nonces/AAD, malformed lengths, maximum sizes,
strict pipeline definition decoding, output encodings and direct HTTP
hash execution. The usual Go and native deployment CI gates remain.

6M-6O must add explicit operation-scoped Vault dependency authorization,
typed cryptographic references, key lifecycle and runtime/management
integration, before any keyed operation becomes executable in a Flux.
