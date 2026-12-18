package processing

import (
	"encoding/base64"
	"encoding/hex"

	"github.com/fredsm/conflux-service-hub/internal/payloadcrypto"
)

// HashConfig deliberately has no key, reference, salt, or client-controlled
// algorithm parameters. Keyed operations are not part of the executable
// catalog until their scoped dependency boundary is installed.
type HashConfig struct {
	Algorithm string `json:"algorithm"`
	Encoding  string `json:"encoding"`
}

func (c *HashConfig) format() (Format, bool) {
	if c == nil || payloadcrypto.DigestSize(c.Algorithm) == 0 {
		return "", false
	}
	switch c.Encoding {
	case "raw":
		return Bytes, true
	case "hex", "base64":
		return Text, true
	}
	return "", false
}

func hashData(data []byte, c *HashConfig, limit int) ([]byte, error) {
	if _, ok := c.format(); !ok {
		return nil, ErrDefinition
	}
	n := payloadcrypto.DigestSize(c.Algorithm)
	switch c.Encoding {
	case "hex":
		n = hex.EncodedLen(n)
	case "base64":
		n = base64.StdEncoding.EncodedLen(n)
	}
	if n > limit {
		return nil, ErrLimit
	}
	digest, err := payloadcrypto.Digest(c.Algorithm, data)
	if err != nil {
		return nil, ErrLimit
	}
	if c.Encoding == "raw" {
		return digest, nil
	}
	defer clear(digest)
	out := make([]byte, n)
	if c.Encoding == "hex" {
		hex.Encode(out, digest)
	} else {
		base64.StdEncoding.Encode(out, digest)
	}
	return out, nil
}
