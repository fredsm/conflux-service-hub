package tlsmaterial

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"
)

func TestCSRProofAndExtensions(t *testing.T) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	makeCSR := func(tpl x509.CertificateRequest, k any) string {
		t.Helper()
		der, e := x509.CreateCertificateRequest(rand.Reader, &tpl, k)
		if e != nil {
			t.Fatal(e)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	}
	good := x509.CertificateRequest{Subject: pkix.Name{CommonName: "edge.home"}, DNSNames: []string{"edge.home"}}
	text := makeCSR(good, key)
	pub, info, e := ImportCSR(text, "server")
	if e != nil || info.KeyCustody != "external" {
		t.Fatal(info, e)
	}
	defer clear(pub)
	if bytes.Contains(pub, []byte("PRIVATE KEY")) {
		t.Fatal("external secret imported")
	}
	block, _ := pem.Decode([]byte(text))
	block.Bytes[len(block.Bytes)-1] ^= 1
	tampered := string(pem.EncodeToMemory(block))
	for _, bad := range []string{tampered, text + text, text + "\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", "junk\n" + text} {
		if raw, _, e := ImportCSR(bad, "server"); e == nil || raw != nil {
			clear(raw)
			t.Fatal("malformed request accepted")
		}
	}
	for name, change := range map[string]func(*x509.CertificateRequest){
		"subordinate": func(c *x509.CertificateRequest) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 3, 1, 1, 0xff}}}
		},
		"eku": func(c *x509.CertificateRequest) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: []byte{0x30, 0}}}
		},
		"unknown": func(c *x509.CertificateRequest) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}}}
		},
		"email":         func(c *x509.CertificateRequest) { c.EmailAddresses = []string{"x@example.com"} },
		"wildcard":      func(c *x509.CertificateRequest) { c.DNSNames = []string{"*.home"} },
		"duplicate":     func(c *x509.CertificateRequest) { c.DNSNames = []string{"edge.home", "edge.home"} },
		"extra-subject": func(c *x509.CertificateRequest) { c.Subject.Organization = []string{"Unapproved"} },
		"hidden-attribute": func(c *x509.CertificateRequest) {
			c.Attributes = []pkix.AttributeTypeAndValueSET{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}, Value: [][]pkix.AttributeTypeAndValue{{{Type: asn1.ObjectIdentifier{1, 2, 3}, Value: "secret"}}}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			change(&bad)
			if raw, _, e := ImportCSR(makeCSR(bad, key), "server"); e == nil || raw != nil {
				clear(raw)
				t.Fatal("unapproved request admitted")
			}
		})
	}
	if _, _, e = ImportCSR(text, "client"); e == nil {
		t.Fatal("server SAN accepted for client")
	}
	weak, e := rsa.GenerateKey(rand.Reader, 1024)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = ImportCSR(makeCSR(good, weak), "server"); e == nil {
		t.Fatal("weak RSA accepted")
	}
	now := time.Unix(1800000000, 0)
	root, e := GenerateAuthority(AuthorityRequest{CommonName: "Root", Days: 30}, now)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(root)
	for _, input := range [][]byte{pub} {
		signed, kind, got, e := SignCSR(root, input, 10, now)
		if e != nil || kind != "issued-public" || got.SHA256 != info.SHA256 {
			t.Fatal(kind, got, e)
		}
		if bytes.Contains(signed, []byte("PRIVATE KEY")) {
			t.Fatal("key in public chain")
		}
		certs, e := ParsePublicIdentity(signed)
		if e != nil || !certs[0].PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) {
			t.Fatal("CSR key not preserved", e)
		}
		if _, _, e = ParseKeypair(signed); e == nil {
			t.Fatal("public-only leaf admitted as keypair")
		}
	}
	managed, mi, e := GenerateCSR("client", "local-device", nil)
	if e != nil || mi.KeyCustody != "managed" {
		t.Fatal(mi, e)
	}
	defer clear(managed)
	value, _, e := ParseCSRValue(managed)
	if e != nil {
		t.Fatal(e)
	}
	other, _, e := GenerateCSR("client", "other-device", nil)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(other)
	otherValue, _, _ := ParseCSRValue(other)
	value.PrivateKeyPEM = otherValue.PrivateKeyPEM
	mismatch, _ := json.Marshal(value)
	defer clear(mismatch)
	if _, _, e = ParseCSRValue(mismatch); e == nil {
		t.Fatal("wrong managed key admitted")
	}
	signed, kind, _, e := SignCSR(root, managed, 10, now)
	if e != nil || kind != "tls-keypair" {
		t.Fatal(kind, e)
	}
	defer clear(signed)
	pair, chain, e := ParseKeypair(signed)
	if e != nil {
		t.Fatal(e)
	}
	original, _, _ := ParseCSRValue(managed)
	var signedValue KeypairValue
	if json.Unmarshal(signed, &signedValue) != nil || signedValue.PrivateKeyPEM != original.PrivateKeyPEM || pair.PrivateKey == nil || len(chain) != 2 {
		t.Fatal("managed key replaced")
	}
	if b, _, _, e := SignCSR(root, managed, 31, now); e == nil || b != nil {
		clear(b)
		t.Fatal("lifetime exceeded")
	}
}
