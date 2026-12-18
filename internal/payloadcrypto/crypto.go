// Package payloadcrypto provides bounded, side-effect-free cryptographic
// operations for trusted callers. It does not resolve, store, authorize, or
// generate persistent keys. Keyed operations must not be exposed directly to
// a Flux or management caller without a scoped Vault capability.
package payloadcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"hash"
)

const (
	MaxPayload          = 8 << 20
	MaxAAD              = 4096
	EncryptionAlgorithm = "aes-256-gcm"
	SignatureAlgorithm  = "ed25519"
	SHA256              = "sha256"
	SHA512              = "sha512"
	HMACSHA256          = "hmac-sha256"
	HMACSHA512          = "hmac-sha512"
	NonceBytes          = 12
	TagBytes            = 16
	EncryptionOverhead  = NonceBytes + TagBytes
)

var (
	ErrAlgorithm      = errors.New("unsupported cryptographic algorithm")
	ErrKey            = errors.New("invalid cryptographic key")
	ErrLimit          = errors.New("cryptographic size limit")
	ErrAuthentication = errors.New("cryptographic authentication failed")
	ErrEntropy        = errors.New("cryptographic randomness unavailable")
)

func digestFactory(algorithm string) (func() hash.Hash, error) {
	switch algorithm {
	case SHA256:
		return sha256.New, nil
	case SHA512:
		return sha512.New, nil
	default:
		return nil, ErrAlgorithm
	}
}

func DigestSize(algorithm string) int {
	f, err := digestFactory(algorithm)
	if err != nil {
		return 0
	}
	return f().Size()
}

// Digest hashes the exact input bytes, not a canonicalized JSON representation.
func Digest(algorithm string, payload []byte) ([]byte, error) {
	if len(payload) > MaxPayload {
		return nil, ErrLimit
	}
	f, err := digestFactory(algorithm)
	if err != nil {
		return nil, err
	}
	h := f()
	_, _ = h.Write(payload)
	return h.Sum(nil), nil
}

func macFactory(algorithm string) (func() hash.Hash, error) {
	switch algorithm {
	case HMACSHA256:
		return sha256.New, nil
	case HMACSHA512:
		return sha512.New, nil
	default:
		return nil, ErrAlgorithm
	}
}

// MAC expects dedicated random key material, never a password or AES key.
// The supported key length is 32 through 64 bytes.
func MAC(algorithm string, key, payload []byte) ([]byte, error) {
	if len(payload) > MaxPayload {
		return nil, ErrLimit
	}
	if len(key) < 32 || len(key) > 64 {
		return nil, ErrKey
	}
	f, err := macFactory(algorithm)
	if err != nil {
		return nil, err
	}
	h := hmac.New(f, key)
	_, _ = h.Write(payload)
	return h.Sum(nil), nil
}

func VerifyMAC(algorithm string, key, payload, tag []byte) error {
	f, err := macFactory(algorithm)
	if err != nil {
		return err
	}
	if len(tag) != f().Size() {
		return ErrAuthentication
	}
	want, err := MAC(algorithm, key, payload)
	if err != nil {
		return err
	}
	defer clear(want)
	if !hmac.Equal(want, tag) {
		return ErrAuthentication
	}
	return nil
}

func aead(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrKey
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrKey
	}
	return cipher.NewGCM(b)
}

// Encrypt produces nonce || ciphertext || authentication tag (12-byte nonce,
// 16-byte tag). AAD is authenticated but not included in the output. The
// caller must enforce key usage/rotation limits before enabling this in a
// service. Nonces are always generated here, never accepted from a client.
func Encrypt(key, payload, aad []byte) ([]byte, error) {
	if len(payload) > MaxPayload-EncryptionOverhead || len(aad) > MaxAAD {
		return nil, ErrLimit
	}
	g, err := aead(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, NonceBytes, len(payload)+EncryptionOverhead)
	if _, err = rand.Read(out); err != nil {
		clear(out)
		return nil, ErrEntropy
	}
	return g.Seal(out, out[:NonceBytes], payload, aad), nil
}

// Decrypt returns no plaintext unless authentication succeeds.
func Decrypt(key, envelope, aad []byte) ([]byte, error) {
	if len(envelope) > MaxPayload || len(aad) > MaxAAD {
		return nil, ErrLimit
	}
	if len(envelope) < EncryptionOverhead {
		return nil, ErrAuthentication
	}
	g, err := aead(key)
	if err != nil {
		return nil, err
	}
	plain, err := g.Open(nil, envelope[:NonceBytes], envelope[NonceBytes:], aad)
	if err != nil {
		return nil, ErrAuthentication
	}
	return plain, nil
}

// Sign uses the standard Ed25519 algorithm with a 32-byte seed, not a
// prehashed payload or an arbitrary private-key encoding.
func Sign(seed, payload []byte) ([]byte, error) {
	if len(payload) > MaxPayload {
		return nil, ErrLimit
	}
	if len(seed) != ed25519.SeedSize {
		return nil, ErrKey
	}
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	return ed25519.Sign(private, payload), nil
}

func Verify(public, payload, signature []byte) error {
	if len(payload) > MaxPayload {
		return ErrLimit
	}
	if len(public) != ed25519.PublicKeySize {
		return ErrKey
	}
	if len(signature) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(public), payload, signature) {
		return ErrAuthentication
	}
	return nil
}
