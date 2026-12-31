package tlsmaterial

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

// ManagedCertificateInfo contains only public metadata. It deliberately does
// not assert that a peer trusts the issuer or that a service may use the key.
type ManagedCertificateInfo struct {
	CertificateInfo
	Subject            string   `json:"subject"`
	Issuer             string   `json:"issuer"`
	Serial             string   `json:"serial"`
	DNSNames           []string `json:"dns_names,omitempty"`
	IPAddresses        []string `json:"ip_addresses,omitempty"`
	CA                 bool     `json:"ca"`
	SelfSigned         bool     `json:"self_signed"`
	Usages             []string `json:"usages"`
	PublicKeyAlgorithm string   `json:"public_key_algorithm"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
}

func managedInfo(c *x509.Certificate, chainLength int) ManagedCertificateInfo {
	fp := sha256.Sum256(c.Raw)
	info := ManagedCertificateInfo{
		CertificateInfo: CertificateInfo{SHA256: hex.EncodeToString(fp[:]), NotBefore: c.NotBefore.Unix(), NotAfter: c.NotAfter.Unix(), ChainLength: chainLength},
		Subject:         c.Subject.String(), Issuer: c.Issuer.String(), Serial: c.SerialNumber.Text(16),
		DNSNames: c.DNSNames, CA: c.IsCA, SelfSigned: bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil,
		Usages: []string{}, PublicKeyAlgorithm: c.PublicKeyAlgorithm.String(), SignatureAlgorithm: c.SignatureAlgorithm.String(),
	}
	for _, ip := range c.IPAddresses {
		info.IPAddresses = append(info.IPAddresses, ip.String())
	}
	if slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		info.Usages = append(info.Usages, "server")
	}
	if slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		info.Usages = append(info.Usages, "client")
	}
	return info
}

// InspectManaged validates structure and intended material type. A status of
// current is not chain trust verification. Trust remains an explicit operation.
func InspectManaged(kind string, value []byte, now time.Time) ([]ManagedCertificateInfo, string, error) {
	if now.IsZero() || len(value) == 0 || len(value) > MaxMaterial {
		return nil, "", ErrInvalid
	}
	var certs []*x509.Certificate
	var err error
	switch kind {
	case "certificate":
		var public string
		if json.Unmarshal(value, &public) != nil {
			return nil, "", ErrInvalid
		}
		certs, err = ParseCertificates([]byte(public))
		if err != nil {
			return nil, "", ErrInvalid
		}
		for _, c := range certs {
			if !c.IsCA || !c.BasicConstraintsValid || c.KeyUsage&x509.KeyUsageCertSign == 0 {
				return nil, "", ErrInvalid
			}
			if bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
				return nil, "", ErrInvalid
			}
		}
	case "issued-public":
		certs, err = ParsePublicIdentity(value)
		if err != nil {
			return nil, "", ErrInvalid
		}
	case "ca-keypair":
		_, certs, err = ParseCAKeypair(value)
		if err != nil {
			return nil, "", ErrInvalid
		}
	case "tls-keypair":
		_, certs, err = ParseKeypair(value)
		if err != nil {
			return nil, "", ErrInvalid
		}
		leaf := certs[0]
		if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 || (!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth)) {
			return nil, "", ErrInvalid
		}
		if bytes.Equal(leaf.RawIssuer, leaf.RawSubject) && leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
			return nil, "", ErrInvalid
		}
		if slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && len(leaf.DNSNames)+len(leaf.IPAddresses) == 0 {
			return nil, "", ErrInvalid
		}
	default:
		return nil, "", ErrInvalid
	}
	out := make([]ManagedCertificateInfo, 0, len(certs))
	status := "current"
	for _, c := range certs {
		if len(c.UnhandledCriticalExtensions) != 0 {
			return nil, "", ErrInvalid
		}
		if !now.Before(c.NotAfter) {
			status = "expired"
		} else if now.Before(c.NotBefore) && status != "expired" {
			status = "not_yet_valid"
		}
		out = append(out, managedInfo(c, len(certs)))
	}
	return out, status, nil
}

type SelfSignedRequest struct {
	Usage      string   `json:"usage"`
	CommonName string   `json:"common_name"`
	Names      []string `json:"names"`
	Days       int      `json:"days"`
}

// leafTemplate is the only input path for locally generated identities.
func identityTemplate(in SelfSignedRequest, now time.Time) (*x509.Certificate, error) {
	if now.IsZero() || in.Days < 1 || in.Days > 365 || strings.TrimSpace(in.CommonName) == "" || len(in.CommonName) > 128 || !utf8.ValidString(in.CommonName) {
		return nil, ErrInvalid
	}
	for _, r := range in.CommonName {
		if unicode.IsControl(r) {
			return nil, ErrInvalid
		}
	}
	var eku x509.ExtKeyUsage
	switch in.Usage {
	case "server":
		eku = x509.ExtKeyUsageServerAuth
		if len(in.Names) < 1 || len(in.Names) > 16 {
			return nil, ErrInvalid
		}
	case "client":
		eku = x509.ExtKeyUsageClientAuth
		if len(in.Names) != 0 {
			return nil, ErrInvalid
		}
	default:
		return nil, ErrInvalid
	}
	tpl := &x509.Certificate{Subject: pkix.Name{CommonName: in.CommonName}, NotBefore: now.Add(-time.Minute).UTC(), NotAfter: now.Add(time.Duration(in.Days) * 24 * time.Hour).UTC(),
		BasicConstraintsValid: true, IsCA: false, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku}}
	seen := map[string]bool{}
	for _, name := range in.Names {
		if !connectivity.ValidHost(name) || seen[name] {
			return nil, ErrInvalid
		}
		seen[name] = true
		if ip, err := netip.ParseAddr(name); err == nil {
			if ip.String() != name {
				return nil, ErrInvalid
			}
			tpl.IPAddresses = append(tpl.IPAddresses, net.IP(ip.AsSlice()))
		} else {
			tpl.DNSNames = append(tpl.DNSNames, name)
		}
	}
	return tpl, nil
}

func leafTemplate(in SelfSignedRequest, now time.Time) (*x509.Certificate, error) {
	tpl, e := identityTemplate(in, now)
	if e != nil {
		return nil, e
	}
	// A random nonzero 128-bit serial per issuance, not a predictable counter.
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	tpl.SerialNumber = serial
	return tpl, nil
}

// GenerateSelfSigned makes a non-CA, single-purpose TLS identity. Private
// material is returned only to trusted in-process callers for Vault custody.
func GenerateSelfSigned(in SelfSignedRequest, now time.Time) ([]byte, error) {
	tpl, err := leafTemplate(in, now)
	if err != nil {
		return nil, err
	}
	return generateLeaf(tpl, tpl, nil, now)
}

// generateLeaf creates a fresh key and encodes the leaf-first chain. In the
// self-signed case parentKey is nil; otherwise only typed CA code calls this.
func generateLeaf(tpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, now time.Time) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	signer := parentKey
	if signer == nil {
		signer = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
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
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if parentKey != nil {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: parent.Raw})...)
	}
	value, err := json.Marshal(KeypairValue{CertificatePEM: string(chain), PrivateKeyPEM: string(keyPEM)})
	if err != nil {
		return nil, err
	}
	if _, status, e := InspectManaged("tls-keypair", value, now); e != nil || status != "current" {
		clear(value)
		return nil, ErrInvalid
	}
	return value, nil
}
