package tlsmaterial

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"time"
)

// IssueLeaf accepts only a validated local private CA and the same bounded,
// single-purpose identity request used for self-signed leaves. No arbitrary
// extensions or private key supplied by a caller can reach signing.
func IssueLeaf(authority []byte, in SelfSignedRequest, now time.Time) ([]byte, ManagedCertificateInfo, ManagedCertificateInfo, error) {
	var empty ManagedCertificateInfo
	tpl, root, key, e := issuingTemplate(authority, in, now)
	if e != nil {
		return nil, empty, empty, e
	}
	raw, e := generateLeaf(tpl, root, key, now)
	if e != nil {
		return nil, empty, empty, e
	}
	_, chain, e := ParseKeypair(raw)
	if e != nil || len(chain) != 2 || !bytes.Equal(chain[1].Raw, root.Raw) {
		clear(raw)
		return nil, empty, empty, ErrInvalid
	}
	if e = verifyIssuedChain(chain, root, in, now); e != nil {
		clear(raw)
		return nil, empty, empty, e
	}
	return raw, managedInfo(chain[0], 2), managedInfo(root, 1), nil
}

func issuingTemplate(authority []byte, in SelfSignedRequest, now time.Time) (*x509.Certificate, *x509.Certificate, *ecdsa.PrivateKey, error) {
	tpl, e := leafTemplate(in, now)
	if e != nil {
		return nil, nil, nil, e
	}
	pair, certs, e := ParseCAKeypair(authority)
	if e != nil {
		return nil, nil, nil, ErrInvalid
	}
	root := certs[0]
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || !inTime(root, now) || tpl.SerialNumber.Cmp(root.SerialNumber) == 0 {
		return nil, nil, nil, ErrInvalid
	}
	// Bound the entire leaf validity interval by its issuer. Do not silently
	// shorten a requested lifetime. Clamp only the one-minute clock skew.
	tpl.NotBefore = tpl.NotBefore.Truncate(time.Second)
	tpl.NotAfter = tpl.NotAfter.Truncate(time.Second)
	if tpl.NotBefore.Before(root.NotBefore) {
		tpl.NotBefore = root.NotBefore
	}
	if tpl.NotAfter.After(root.NotAfter) || !tpl.NotAfter.After(tpl.NotBefore) {
		return nil, nil, nil, ErrInvalid
	}
	return tpl, root, key, nil
}

func verifyIssuedChain(chain []*x509.Certificate, root *x509.Certificate, in SelfSignedRequest, now time.Time) error {
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, e := VerifyPeerCertificates(chain, roots, in.Usage, in.Names, now); e != nil {
		return ErrInvalid
	}
	leaf := chain[0]
	want := x509.ExtKeyUsageClientAuth
	if in.Usage == "server" {
		want = x509.ExtKeyUsageServerAuth
	}
	if leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != want || len(leaf.UnknownExtKeyUsage) != 0 ||
		leaf.NotBefore.Before(root.NotBefore) || leaf.NotAfter.After(root.NotAfter) || leaf.SerialNumber.Cmp(root.SerialNumber) == 0 {
		return ErrInvalid
	}
	return nil
}
