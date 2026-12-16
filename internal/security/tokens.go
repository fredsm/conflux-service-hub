package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
)

func RandomToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil { return "", err }
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func TokenHash(token string) ([]byte, bool) {
	if len(token) != 43 { return nil, false }
	b, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(b) != 32 { return nil, false }
	sum := sha256.Sum256(b)
	return sum[:], true
}

// The CSRF value is domain-separated from the cookie's database verifier.
// Only the authenticated same-origin client can obtain it from the API.
func CSRFToken(token string) string {
	sum := sha256.Sum256([]byte("conflux/csrf/v1:" + token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
func ValidCSRF(token, proof string) bool {
	return proof != "" && subtle.ConstantTimeCompare([]byte(CSRFToken(token)), []byte(proof)) == 1
}
