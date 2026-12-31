package tlsmaterial

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"slices"
	"time"
)

const MaxCSR = 16 << 10

var (
	oidCN               = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidSAN              = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidExtensionRequest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}
)

type CSRValue struct {
	CSRPEM        string `json:"csr_pem"`
	Usage         string `json:"usage"`
	PrivateKeyPEM string `json:"private_key_pem,omitempty"`
}
type CSRInfo struct {
	SHA256             string   `json:"sha256"`
	CommonName         string   `json:"common_name"`
	Names              []string `json:"names"`
	Usage              string   `json:"usage"`
	PublicKeyAlgorithm string   `json:"public_key_algorithm"`
	KeyCustody         string   `json:"key_custody"`
}

// Strictly allow one PKCS#10 extensionRequest containing only a DNS/IP SAN.
// Go's parser ignores malformed or unknown attributes; inspect the signed ASN.1
// ourselves so no hidden attributes, alternate names or extension requests pass.
func csrNames(c *x509.CertificateRequest) ([]string, error) {
	var tbs struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes []asn1.RawValue `asn1:"tag:0"`
	}
	if rest, e := asn1.Unmarshal(c.RawTBSCertificateRequest, &tbs); e != nil || len(rest) != 0 || tbs.Version != 0 || len(tbs.Attributes) > 1 {
		return nil, ErrInvalid
	}
	if encoded, e := asn1.Marshal(tbs); e != nil || !bytes.Equal(encoded, c.RawTBSCertificateRequest) {
		return nil, ErrInvalid
	}
	// Only a single CN is admitted; other subject fields are not silently discarded.
	var subject pkix.RDNSequence
	if rest, e := asn1.Unmarshal(c.RawSubject, &subject); e != nil || len(rest) != 0 || len(subject) != 1 || len(subject[0]) != 1 || !subject[0][0].Type.Equal(oidCN) {
		return nil, ErrInvalid
	}
	names := []string{}
	if len(tbs.Attributes) == 0 {
		if len(c.Extensions) != 0 {
			return nil, ErrInvalid
		}
		return names, nil
	}
	var attr struct {
		ID     asn1.ObjectIdentifier
		Values []asn1.RawValue `asn1:"set"`
	}
	if rest, e := asn1.Unmarshal(tbs.Attributes[0].FullBytes, &attr); e != nil || len(rest) != 0 || !attr.ID.Equal(oidExtensionRequest) || len(attr.Values) != 1 {
		return nil, ErrInvalid
	}
	if encoded, e := asn1.Marshal(attr); e != nil || !bytes.Equal(encoded, tbs.Attributes[0].FullBytes) {
		return nil, ErrInvalid
	}
	var extensions []pkix.Extension
	if rest, e := asn1.Unmarshal(attr.Values[0].FullBytes, &extensions); e != nil || len(rest) != 0 || len(extensions) != 1 || !extensions[0].Id.Equal(oidSAN) || len(c.Extensions) != 1 {
		return nil, ErrInvalid
	}
	if encoded, e := asn1.Marshal(extensions); e != nil || !bytes.Equal(encoded, attr.Values[0].FullBytes) {
		return nil, ErrInvalid
	}
	var sans []asn1.RawValue
	if rest, e := asn1.Unmarshal(extensions[0].Value, &sans); e != nil || len(rest) != 0 || len(sans) < 1 || len(sans) > 16 {
		return nil, ErrInvalid
	}
	var dns []string
	var ips []net.IP
	for _, san := range sans {
		if san.Class != asn1.ClassContextSpecific || san.IsCompound {
			return nil, ErrInvalid
		}
		switch san.Tag {
		case 2:
			name := string(san.Bytes)
			names = append(names, name)
			dns = append(dns, name)
		case 7:
			if len(san.Bytes) != 4 && len(san.Bytes) != 16 {
				return nil, ErrInvalid
			}
			ip := net.IP(san.Bytes)
			if len(san.Bytes) == 16 && ip.To4() != nil {
				return nil, ErrInvalid
			}
			names = append(names, ip.String())
			ips = append(ips, ip)
		default:
			return nil, ErrInvalid
		}
	}
	if !slices.Equal(dns, c.DNSNames) || !slices.EqualFunc(ips, c.IPAddresses, func(a, b net.IP) bool { return a.Equal(b) }) || len(c.EmailAddresses)+len(c.URIs) != 0 {
		return nil, ErrInvalid
	}
	return names, nil
}

func parseCSR(text, usage string) (*x509.CertificateRequest, CSRInfo, error) {
	var info CSRInfo
	if len(text) == 0 || len(text) > MaxCSR {
		return nil, info, ErrInvalid
	}
	raw := bytes.TrimSpace([]byte(text))
	if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE REQUEST-----")) || bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
		return nil, info, ErrInvalid
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, info, ErrInvalid
	}
	c, e := x509.ParseCertificateRequest(block.Bytes)
	if e != nil || !safePublicKey(c.PublicKey) || !safeSignature(c.SignatureAlgorithm) || c.CheckSignature() != nil {
		return nil, info, ErrInvalid
	}
	names, e := csrNames(c)
	if e != nil {
		return nil, info, e
	}
	// Reuse the same identity constraints as direct issuance. No extensions
	// from the CSR are ever copied into the certificate.
	if _, e = identityTemplate(SelfSignedRequest{Usage: usage, CommonName: c.Subject.CommonName, Names: names, Days: 1}, time.Unix(1, 0)); e != nil {
		return nil, info, e
	}
	sum := sha256.Sum256(c.Raw)
	return c, CSRInfo{SHA256: hex.EncodeToString(sum[:]), CommonName: c.Subject.CommonName, Names: names, Usage: usage, PublicKeyAlgorithm: c.PublicKeyAlgorithm.String(), KeyCustody: "external"}, nil
}

// ParseCSRValue validates a protected pending record. Locally generated keys
// are always P-256 PKCS#8 and must match the proof-of-possession public key.
func ParseCSRValue(raw []byte) (CSRValue, CSRInfo, error) {
	var v CSRValue
	var info CSRInfo
	if len(raw) == 0 || len(raw) > MaxMaterial {
		return v, info, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF {
		return CSRValue{}, info, ErrInvalid
	}
	c, info, e := parseCSR(v.CSRPEM, v.Usage)
	if e != nil {
		return CSRValue{}, CSRInfo{}, e
	}
	if v.PrivateKeyPEM != "" {
		keyPEM := []byte(v.PrivateKeyPEM)
		defer clear(keyPEM)
		if !bytes.HasPrefix(keyPEM, []byte("-----BEGIN PRIVATE KEY-----")) || bytes.Count(keyPEM, []byte("-----BEGIN ")) != 1 {
			return CSRValue{}, CSRInfo{}, ErrInvalid
		}
		b, rest := pem.Decode(keyPEM)
		if b == nil || b.Type != "PRIVATE KEY" || len(b.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return CSRValue{}, CSRInfo{}, ErrInvalid
		}
		defer clear(b.Bytes)
		key, e := x509.ParsePKCS8PrivateKey(b.Bytes)
		k, ok := key.(*ecdsa.PrivateKey)
		pub, okPub := c.PublicKey.(*ecdsa.PublicKey)
		if e != nil || !ok || !okPub || k.Curve != elliptic.P256() || !k.PublicKey.Equal(pub) {
			return CSRValue{}, CSRInfo{}, ErrInvalid
		}
		info.KeyCustody = "managed"
	}
	return v, info, nil
}

func ImportCSR(text, usage string) ([]byte, CSRInfo, error) {
	c, info, e := parseCSR(text, usage)
	if e != nil {
		return nil, info, e
	}
	raw, e := json.Marshal(CSRValue{CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: c.Raw})), Usage: usage})
	return raw, info, e
}
func GenerateCSR(usage, commonName string, names []string) ([]byte, CSRInfo, error) {
	var info CSRInfo
	tpl, e := identityTemplate(SelfSignedRequest{Usage: usage, CommonName: commonName, Names: names, Days: 1}, time.Unix(1, 0))
	if e != nil {
		return nil, info, e
	}
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, info, e
	}
	der, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: tpl.Subject, DNSNames: tpl.DNSNames, IPAddresses: tpl.IPAddresses}, k)
	if e != nil {
		return nil, info, e
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		return nil, info, e
	}
	defer clear(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(keyPEM)
	raw, e := json.Marshal(CSRValue{CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), Usage: usage, PrivateKeyPEM: string(keyPEM)})
	if e != nil {
		return nil, info, e
	}
	if _, info, e = ParseCSRValue(raw); e != nil {
		clear(raw)
		return nil, CSRInfo{}, e
	}
	return raw, info, nil
}

// SignCSR rebuilds a leaf template, signs only its verified CSR public key,
// and returns either public-only material or a matching locally held keypair.
func SignCSR(authority, pending []byte, days int, now time.Time) (raw []byte, kind string, info CSRInfo, err error) {
	v, info, e := ParseCSRValue(pending)
	if e != nil {
		return nil, "", CSRInfo{}, e
	}
	c, _, e := parseCSR(v.CSRPEM, v.Usage)
	if e != nil {
		return nil, "", CSRInfo{}, e
	}
	in := SelfSignedRequest{Usage: info.Usage, CommonName: info.CommonName, Names: info.Names, Days: days}
	tpl, root, key, e := issuingTemplate(authority, in, now)
	if e != nil {
		return nil, "", info, e
	}
	der, e := x509.CreateCertificate(rand.Reader, tpl, root, c.PublicKey, key)
	if e != nil {
		return nil, "", info, e
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...)
	certs, e := ParseCertificates(chain)
	if e != nil || len(certs) != 2 || !bytes.Equal(certs[1].Raw, root.Raw) {
		return nil, "", info, ErrInvalid
	}
	a, e := x509.MarshalPKIXPublicKey(c.PublicKey)
	if e != nil {
		return nil, "", info, ErrInvalid
	}
	b, e := x509.MarshalPKIXPublicKey(certs[0].PublicKey)
	if e != nil || !bytes.Equal(a, b) {
		return nil, "", info, ErrInvalid
	}
	if e = verifyIssuedChain(certs, root, in, now); e != nil {
		return nil, "", info, e
	}
	kind = "issued-public"
	if info.KeyCustody == "managed" {
		kind = "tls-keypair"
		raw, e = json.Marshal(KeypairValue{CertificatePEM: string(chain), PrivateKeyPEM: v.PrivateKeyPEM})
		if e == nil {
			_, _, e = ParseKeypair(raw)
		}
	} else {
		raw, e = json.Marshal(string(chain))
	}
	if e != nil {
		clear(raw)
		return nil, "", info, e
	}
	return raw, kind, info, nil
}

// ParsePublicIdentity is deliberately distinct from CA bundles and TLS
// keypairs. It can never be used as either a trust anchor or a server identity.
func ParsePublicIdentity(raw []byte) ([]*x509.Certificate, error) {
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return nil, ErrInvalid
	}
	c, e := ParseCertificates([]byte(text))
	if e != nil || len(c) != 2 {
		return nil, ErrInvalid
	}
	leaf, root := c[0], c[1]
	if leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || (leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth && leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth) ||
		len(leaf.UnknownExtKeyUsage) != 0 || len(leaf.UnhandledCriticalExtensions) != 0 ||
		!root.IsCA || !root.BasicConstraintsValid || !root.MaxPathLenZero || root.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign ||
		!bytes.Equal(root.RawSubject, root.RawIssuer) || root.CheckSignatureFrom(root) != nil || leaf.CheckSignatureFrom(root) != nil ||
		leaf.NotBefore.Before(root.NotBefore) || leaf.NotAfter.After(root.NotAfter) || leaf.SerialNumber.Cmp(root.SerialNumber) == 0 {
		return nil, ErrInvalid
	}
	return c, nil
}
