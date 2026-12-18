package processing

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/fredsm/conflux-service-hub/internal/payloadcrypto"
)

type CryptoConfig struct {
	Algorithm  string `json:"algorithm"`
	KeyRef     string `json:"key_ref"`
	KeyVersion int64  `json:"key_version"`
	AAD        string `json:"aad,omitempty"`
}

type CryptoUse struct {
	StepID    string
	Operation string
	Config    CryptoConfig
}

func (u CryptoUse) KeyType() string {
	switch u.Operation {
	case "encrypt", "decrypt":
		return "encryption-key"
	case "mac", "verify-mac":
		return "mac-key"
	case "sign":
		return "signing-key"
	case "verify-signature":
		return "verification-key"
	}
	return ""
}

func isCrypto(op string) bool {
	switch op {
	case "encrypt", "decrypt", "mac", "verify-mac", "sign", "verify-signature":
		return true
	}
	return false
}

func (c *CryptoConfig) valid(op string, format Format) bool {
	if c == nil || c.KeyVersion < 1 || !strings.HasPrefix(c.KeyRef, "vault://") || !ValidID(strings.TrimPrefix(c.KeyRef, "vault://")) || len(c.AAD) > payloadcrypto.MaxAAD || !utf8.ValidString(c.AAD) {
		return false
	}
	switch op {
	case "encrypt", "decrypt":
		return c.Algorithm == payloadcrypto.EncryptionAlgorithm && (op != "decrypt" || format == Bytes)
	case "mac", "verify-mac":
		return c.AAD == "" && (c.Algorithm == payloadcrypto.HMACSHA256 || c.Algorithm == payloadcrypto.HMACSHA512) && (op != "verify-mac" || format == Bytes)
	case "sign", "verify-signature":
		return c.AAD == "" && c.Algorithm == payloadcrypto.SignatureAlgorithm && (op != "verify-signature" || format == Bytes)
	}
	return false
}

// CryptoUses returns a detached, metadata-only list of the plan's key uses.
func (p *Plan) CryptoUses() []CryptoUse {
	var out []CryptoUse
	if p != nil {
		for _, s := range p.steps {
			if s.Crypto != nil {
				out = append(out, CryptoUse{StepID: s.ID, Operation: s.Operation, Config: *s.Crypto})
			}
		}
	}
	return out
}

// CryptoExecutor is a trusted, operation-only capability. It is bound by the
// adapter to the exact admitted Flux and pipeline revision for this execution.
// No key or unrestricted Vault resolver enters the processing engine.
type CryptoExecutor func(context.Context, string, []byte, int) ([]byte, error)
