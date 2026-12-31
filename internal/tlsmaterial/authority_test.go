package tlsmaterial

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"
)

func TestAuthorityConstraints(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, in := range []AuthorityRequest{{"", 30}, {"Root", 0}, {"Root", 3651}, {"bad\nname", 30}} {
		if b, e := GenerateAuthority(in, now); e == nil || b != nil {
			clear(b)
			t.Fatal("invalid authority accepted")
		}
	}
	raw, e := GenerateAuthority(AuthorityRequest{"Home Root", 1825}, now)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	pair, certs, e := ParseCAKeypair(raw)
	if e != nil {
		t.Fatal(e)
	}
	c := certs[0]
	if !c.IsCA || !c.MaxPathLenZero || c.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || c.CheckSignatureFrom(c) != nil || c.NotAfter.Unix() != now.Add(1825*24*time.Hour).Unix() {
		t.Fatal("bad root constraints")
	}
	if _, _, e := ParseKeypair(raw); e == nil {
		t.Fatal("root admitted as TLS identity")
	}
	meta, status, e := InspectManaged("ca-keypair", raw, now)
	if e != nil || status != "current" || len(meta) != 1 || !meta[0].CA || !meta[0].SelfSigned {
		t.Fatal(meta, status, e)
	}
	if _, status, e = InspectManaged("ca-keypair", raw, c.NotAfter); e != nil || status != "expired" {
		t.Fatal(status, e)
	}
	leaf, e := GenerateSelfSigned(SelfSignedRequest{Usage: "client", CommonName: "client", Days: 30}, now)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(leaf)
	if _, _, e = ParseCAKeypair(leaf); e == nil {
		t.Fatal("leaf admitted as authority")
	}
	var input KeypairValue
	if e = json.Unmarshal(raw, &input); e != nil {
		t.Fatal(e)
	}
	for name, change := range map[string]func(*x509.Certificate){
		"subordinate":          func(c *x509.Certificate) { c.MaxPathLen = 1; c.MaxPathLenZero = false },
		"server-eku":           func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
		"missing-cert-sign":    func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCRLSign },
		"additional-key-usage": func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageDigitalSignature },
		"san":                  func(c *x509.Certificate) { c.DNSNames = []string{"root.home"} },
	} {
		t.Run(name, func(t *testing.T) {
			tpl := *c
			tpl.Extensions = nil
			tpl.ExtraExtensions = nil
			change(&tpl)
			key := pair.PrivateKey.(*ecdsa.PrivateKey)
			der, e := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
			if e != nil {
				t.Fatal(e)
			}
			bad, e := json.Marshal(KeypairValue{CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), PrivateKeyPEM: input.PrivateKeyPEM})
			if e != nil {
				t.Fatal(e)
			}
			defer clear(bad)
			if _, _, e = ParseCAKeypair(bad); e == nil {
				t.Fatal("invalid signing constraints accepted")
			}
		})
	}
	another, e := GenerateAuthority(AuthorityRequest{"Another root", 30}, now)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(another)
	var wrong KeypairValue
	if e = json.Unmarshal(another, &wrong); e != nil {
		t.Fatal(e)
	}
	wrong.CertificatePEM = input.CertificatePEM
	mismatched, e := json.Marshal(wrong)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(mismatched)
	if _, _, e = ParseCAKeypair(mismatched); e == nil {
		t.Fatal("mismatched key admitted")
	}
}
