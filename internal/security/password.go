package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/argon2"
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$`)
func ValidUsername(name string) bool { return usernamePattern.MatchString(name) }

const (
	passwordMemory = 64 * 1024
	passwordTime = 3
	passwordThreads = 2
	passwordPrefix = "$argon2id$v=19$m=65536,t=3,p=2$"
)

func HashPassword(password []byte) (string, error) {
	if len(password) < 12 || len(password) > 1024 {
		return "", errors.New("password must contain 12 to 1024 bytes")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil { return "", err }
	key := argon2.IDKey(password, salt, passwordTime, passwordMemory, passwordThreads, 32)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("%s%s$%s", passwordPrefix, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// VerifyPassword accepts only the current bounded parameters. Future versions
// must explicitly validate their costs before hashing untrusted records.
func VerifyPassword(password []byte, encoded string) bool {
	if len(password) > 1024 || !strings.HasPrefix(encoded, passwordPrefix) { return false }
	parts := strings.Split(strings.TrimPrefix(encoded, passwordPrefix), "$")
	if len(parts) != 2 || len(parts[0]) != 22 || len(parts[1]) != 43 { return false }
	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[0])
	if err != nil || len(salt) != 16 { return false }
	want, err := b64.DecodeString(parts[1])
	if err != nil || len(want) != 32 { return false }
	key := argon2.IDKey(password, salt, passwordTime, passwordMemory, passwordThreads, 32)
	return subtle.ConstantTimeCompare(key, want) == 1
}
