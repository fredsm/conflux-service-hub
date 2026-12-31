package tlsmaterial

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/testutil"
)

func TestGeneratedCertificateIsSinglePurposeAndNotCA(t *testing.T) {
	now := time.Unix(1800000000, 0)
	base := SelfSignedRequest{Usage: "server", CommonName: "edge.home", Names: []string{"edge.home", "127.0.0.1"}, Days: 30}
	for _, in := range []SelfSignedRequest{base, {Usage: "client", CommonName: "device", Days: 30}} {
		raw, e := GenerateSelfSigned(in, now)
		if e != nil {
			t.Fatal(e)
		}
		defer clear(raw)
		_, certs, e := ParseKeypair(raw)
		if e != nil {
			t.Fatal(e)
		}
		c := certs[0]
		if c.IsCA || c.KeyUsage&x509.KeyUsageCertSign != 0 || len(c.ExtKeyUsage) != 1 || c.NotAfter.Sub(now) != 30*24*time.Hour {
			t.Fatal("unsafe generated identity")
		}
		roots := x509.NewCertPool()
		roots.AddCert(c)
		if _, e = VerifyKeypair(raw, roots, in.Usage, in.Names, now); e != nil {
			t.Fatal(e)
		}
		other := x509.ExtKeyUsageClientAuth
		if in.Usage == "client" {
			other = x509.ExtKeyUsageServerAuth
		}
		if _, e = c.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{other}}); e == nil {
			t.Fatal("wrong use accepted")
		}
		meta, status, e := InspectManaged("tls-keypair", raw, now)
		if e != nil || status != "current" || len(meta) != 1 || !meta[0].SelfSigned || meta[0].CA {
			t.Fatal(meta, status, e)
		}
		if _, status, e = InspectManaged("tls-keypair", raw, now.Add(31*24*time.Hour)); e != nil || status != "expired" {
			t.Fatal(status, e)
		}
		if _, status, e = InspectManaged("tls-keypair", raw, now.Add(-time.Hour)); e != nil || status != "not_yet_valid" {
			t.Fatal(status, e)
		}
		if _, _, e = InspectManaged("certificate", raw, now); e == nil {
			t.Fatal("identity accepted as CA")
		}
	}
	for _, in := range []SelfSignedRequest{
		{Usage: "ca", CommonName: "root", Days: 365},
		{Usage: "server", CommonName: "bad", Days: 0, Names: []string{"edge.home"}},
		{Usage: "server", CommonName: "bad", Days: 366, Names: []string{"edge.home"}},
		{Usage: "server", CommonName: "bad", Days: 30},
		{Usage: "server", CommonName: "bad", Days: 30, Names: []string{"*.home"}},
		{Usage: "server", CommonName: "bad", Days: 30, Names: []string{"https://edge.home"}},
		{Usage: "server", CommonName: "bad", Days: 30, Names: []string{"edge.home", "edge.home"}},
		{Usage: "client", CommonName: "bad", Days: 30, Names: []string{"edge.home"}},
		{Usage: "client", CommonName: "bad\nname", Days: 30},
	} {
		if raw, e := GenerateSelfSigned(in, now); e == nil {
			clear(raw)
			t.Fatal("invalid input accepted", in)
		}
	}
}
func TestManagedCertificateImportStructure(t *testing.T) {
	now := time.Unix(1800000000, 0)
	ca := testutil.NewCA(t, now, "Private CA")
	cert, key := ca.Issue(t, now, x509.ExtKeyUsageServerAuth, "edge.home", now.Add(time.Hour))
	_, wrong := ca.Issue(t, now, x509.ExtKeyUsageServerAuth, "edge.home", now.Add(time.Hour))
	for _, tc := range []struct {
		kind string
		raw  []byte
		ok   bool
	}{
		{"certificate", testutil.StringJSON(t, ca.PEM), true},
		{"certificate", testutil.StringJSON(t, cert), false},
		{"certificate", testutil.StringJSON(t, ca.PEM+key), false},
		{"tls-keypair", testutil.PairJSON(t, cert+ca.PEM, key), true},
		{"tls-keypair", testutil.PairJSON(t, cert, wrong), false},
		{"tls-keypair", testutil.PairJSON(t, ca.PEM, key), false},
	} {
		_, status, e := InspectManaged(tc.kind, tc.raw, now)
		clear(tc.raw)
		if (e == nil) != tc.ok || (tc.ok && status != "current") {
			t.Fatal(tc.kind, status, e)
		}
	}
}

// A self-signed leaf still cannot masquerade as a signing authority, or
// introduce a critical extension that this implementation cannot enforce.
func TestManagedRejectsUnsafeLeafExtensions(t *testing.T) {
	now := time.Unix(1800000000, 0)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(keyPEM)
	base := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "edge.home"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"edge.home"}}
	signing := base
	signing.KeyUsage |= x509.KeyUsageCertSign
	unknown := base
	unknown.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Critical: true, Value: []byte{5, 0}}}
	for _, tpl := range []x509.Certificate{signing, unknown} {
		der, e := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
		if e != nil {
			t.Fatal(e)
		}
		raw := testutil.PairJSON(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(keyPEM))
		if _, _, e = InspectManaged("tls-keypair", raw, now); e == nil {
			t.Fatal("unsafe identity accepted")
		}
		clear(raw)
	}
}
