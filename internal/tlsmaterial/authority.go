package tlsmaterial

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type AuthorityRequest struct {
	CommonName string `json:"common_name"`
	Days       int    `json:"days"`
}

// ParseCAKeypair is deliberately disjoint from TLS identity parsing. Only a
// self-signed, path-length-zero P-256 root with certificate/CRL signing usage
// is admitted. It cannot be used as a TLS identity through ParseKeypair.
func ParseCAKeypair(value []byte) (tls.Certificate, []*x509.Certificate, error) {
	pair, certs, err := parseKeypair(value, true)
	if err != nil || len(certs) != 1 {
		return tls.Certificate{}, nil, ErrInvalid
	}
	c := certs[0]
	key, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() || c.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
		!c.BasicConstraintsValid || !c.IsCA || !c.MaxPathLenZero || c.MaxPathLen != 0 ||
		c.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign ||
		len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage)+len(c.UnhandledCriticalExtensions) != 0 ||
		len(c.DNSNames)+len(c.IPAddresses)+len(c.EmailAddresses)+len(c.URIs) != 0 ||
		!bytes.Equal(c.RawIssuer, c.RawSubject) || c.CheckSignatureFrom(c) != nil ||
		c.SerialNumber.Sign() <= 0 || c.SerialNumber.BitLen() > 128 ||
		c.Subject.CommonName == "" || !c.NotAfter.After(c.NotBefore) {
		return tls.Certificate{}, nil, ErrInvalid
	}
	return pair, certs, nil
}

// GenerateAuthority creates local signing material only; no trust profile,
// issuance API, or subordinate CA support is enabled here.
func GenerateAuthority(in AuthorityRequest, now time.Time) ([]byte, error) {
	if now.IsZero() || in.Days < 1 || in.Days > 3650 ||
		strings.TrimSpace(in.CommonName) == "" || len(in.CommonName) > 128 || !utf8.ValidString(in.CommonName) {
		return nil, ErrInvalid
	}
	for _, r := range in.CommonName {
		if unicode.IsControl(r) {
			return nil, ErrInvalid
		}
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: in.CommonName},
		NotBefore: now.Add(-time.Minute).UTC(), NotAfter: now.Add(time.Duration(in.Days) * 24 * time.Hour).UTC(),
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(keyPEM)
	raw, err := json.Marshal(KeypairValue{CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), PrivateKeyPEM: string(keyPEM)})
	if err != nil {
		return nil, err
	}
	if _, status, err := InspectManaged("ca-keypair", raw, now); err != nil || status != "current" {
		clear(raw)
		return nil, ErrInvalid
	}
	return raw, nil
}
