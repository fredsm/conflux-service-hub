// Package tlsmaterial validates cryptographic TLS material without opening
// network connections. Only trusted in-process code receives parsed keys.
package tlsmaterial

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"slices"
	"time"
)

const (
	MaxMaterial = 64 << 10
	MaxChain = 16
	MaxAuthorities = 128
)

var ErrInvalid = errors.New("invalid TLS material")

type KeypairValue struct {
	CertificatePEM string `json:"certificate_pem"`
	PrivateKeyPEM string `json:"private_key_pem"`
}

type CertificateInfo struct {
	SHA256 string `json:"sha256"`
	NotBefore int64 `json:"not_before"`
	NotAfter int64 `json:"not_after"`
	ChainLength int `json:"chain_length"`
}

type TrustInfo struct {
	Mode string `json:"mode"`
	CustomAuthorityCount int `json:"custom_authority_count"`
	EarliestCustomExpiry int64 `json:"earliest_custom_expiry,omitempty"`
}

func safePublicKey(key any) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return k.N != nil && k.N.BitLen() >= 2048 && k.N.BitLen() <= 8192 && k.E >= 65537
	case *ecdsa.PublicKey:
		if k.Curve == nil { return false }
		switch k.Curve.Params().Name { case "P-256", "P-384", "P-521": return true }
	case ed25519.PublicKey:
		return len(k) == ed25519.PublicKeySize
	}
	return false
}

func safeSignature(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.SHA256WithRSA,x509.SHA384WithRSA,x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS,x509.SHA384WithRSAPSS,x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA256,x509.ECDSAWithSHA384,x509.ECDSAWithSHA512,x509.PureEd25519:
		return true
	}
	return false
}

// ParseCertificates strictly admits only PEM certificate blocks. Never allow
// keys, unrelated text, legacy weak signature algorithms, or duplicate DER.
func ParseCertificates(raw []byte) ([]*x509.Certificate,error) {
	if len(raw) == 0 || len(raw) > MaxMaterial { return nil,ErrInvalid }
	var out []*x509.Certificate
	seen := make(map[[32]byte]bool)
	for rest := bytes.TrimSpace(raw); len(rest)>0; {
		if len(out)>=MaxChain || !bytes.HasPrefix(rest,[]byte("-----BEGIN CERTIFICATE-----")) { return nil,ErrInvalid }
		block,next := pem.Decode(rest)
		if block==nil || block.Type!="CERTIFICATE" || len(block.Headers)!=0 || bytes.Count(rest[:len(rest)-len(next)],[]byte("-----BEGIN "))!=1 { return nil,ErrInvalid }
		cert,err:=x509.ParseCertificate(block.Bytes)
		if err!=nil || !safePublicKey(cert.PublicKey) || !safeSignature(cert.SignatureAlgorithm) { return nil,ErrInvalid }
		hash:=sha256.Sum256(cert.Raw)
		if seen[hash] { return nil,ErrInvalid }
		seen[hash]=true
		out=append(out,cert)
		rest=bytes.TrimSpace(next)
	}
	if len(out)==0 { return nil,ErrInvalid }
	return out,nil
}

// ParseKeypair validates structure, ordered leaf-to-issuer chain, and matching
// private key. Time, EKU, hostname, and configured trust are checked separately.
func ParseKeypair(value []byte) (tls.Certificate,[]*x509.Certificate,error) {
	return parseKeypair(value, false)
}

func parseKeypair(value []byte, ca bool) (tls.Certificate,[]*x509.Certificate,error) {
	var input KeypairValue
	if len(value)==0 || len(value)>MaxMaterial { return tls.Certificate{},nil,ErrInvalid }
	dec:=json.NewDecoder(bytes.NewReader(value))
	dec.DisallowUnknownFields()
	if dec.Decode(&input)!=nil || dec.Decode(new(any))!=io.EOF { return tls.Certificate{},nil,ErrInvalid }
	certPEM,keyPEM:=[]byte(input.CertificatePEM),[]byte(input.PrivateKeyPEM)
	defer clear(keyPEM)
	certs,err:=ParseCertificates(certPEM)
	if err!=nil || certs[0].IsCA != ca { return tls.Certificate{},nil,ErrInvalid }
	for i:=1;i<len(certs);i++ {
		if certs[i-1].CheckSignatureFrom(certs[i])!=nil { return tls.Certificate{},nil,ErrInvalid }
	}
	keyPEM=bytes.TrimSpace(keyPEM)
	if !bytes.HasPrefix(keyPEM,[]byte("-----BEGIN ")) || bytes.Count(keyPEM,[]byte("-----BEGIN "))!=1 { return tls.Certificate{},nil,ErrInvalid }
	block,rest:=pem.Decode(keyPEM)
	if block==nil || len(block.Headers)!=0 || len(bytes.TrimSpace(rest))!=0 { return tls.Certificate{},nil,ErrInvalid }
	defer clear(block.Bytes)
	switch block.Type {
	case "PRIVATE KEY","RSA PRIVATE KEY","EC PRIVATE KEY":
	default:
		return tls.Certificate{},nil,ErrInvalid
	}
	if !bytes.HasPrefix(keyPEM,[]byte("-----BEGIN "+block.Type+"-----")) { return tls.Certificate{},nil,ErrInvalid }
	pair,err:=tls.X509KeyPair(certPEM,keyPEM)
	if err!=nil { return tls.Certificate{},nil,ErrInvalid }
	pair.Leaf=certs[0]
	return pair,certs,nil
}

func inTime(c *x509.Certificate,now time.Time) bool {
	return !now.IsZero() && !now.Before(c.NotBefore) && now.Before(c.NotAfter)
}

// BuildTrust distinguishes explicit system roots from explicit private roots.
// A custom-only profile never silently falls back to the OS trust store.
func BuildTrust(mode string, bundles [][]byte, now time.Time) (*x509.CertPool,TrustInfo,error) {
	info:=TrustInfo{Mode:mode}
	var pool *x509.CertPool
	switch mode {
	case "system","system-and-custom":
		var err error
		pool,err=x509.SystemCertPool()
		if err!=nil || pool==nil { return nil,info,ErrInvalid }
	case "custom":
		pool=x509.NewCertPool()
	default:
		return nil,info,ErrInvalid
	}
	if now.IsZero() || (mode=="system" && len(bundles)!=0) || (mode!="system" && (len(bundles)==0||len(bundles)>8)) { return nil,info,ErrInvalid }
	seen:=make(map[[32]byte]bool)
	for _,bundle:=range bundles {
		certs,err:=ParseCertificates(bundle)
		if err!=nil { return nil,info,ErrInvalid }
		for _,cert:=range certs {
			hash:=sha256.Sum256(cert.Raw)
			if seen[hash] || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign==0 || !inTime(cert,now) { return nil,info,ErrInvalid }
			seen[hash]=true
			pool.AddCert(cert)
			info.CustomAuthorityCount++
			if info.CustomAuthorityCount>MaxAuthorities { return nil,info,ErrInvalid }
			exp:=cert.NotAfter.Unix()
			if info.EarliestCustomExpiry==0 || exp<info.EarliestCustomExpiry { info.EarliestCustomExpiry=exp }
		}
	}
	return pool,info,nil
}

// VerifyKeypair performs explicit chain validation for a certificate profile.
// The leaf must explicitly permit the requested usage and have a modern TLS
// signing key. Names are required for server profiles and checked against SAN.
func VerifyKeypair(value []byte, roots *x509.CertPool, usage string, names []string, now time.Time) (CertificateInfo,error) {
	_,info,err:=ValidatedKeypair(value,roots,usage,names,now)
	return info,err
}

// ValidatedKeypair returns TLS material only to trusted in-process callers.
// It performs the same checks as the metadata-only validation endpoint.
func ValidatedKeypair(value []byte,roots *x509.CertPool,usage string,names []string,now time.Time)(tls.Certificate,CertificateInfo,error){
	pair,certs,err:=ParseKeypair(value)
	if err!=nil{return tls.Certificate{},CertificateInfo{},ErrInvalid}
	info,err:=VerifyPeerCertificates(certs,roots,usage,names,now)
	if err!=nil{return tls.Certificate{},CertificateInfo{},err}
	return pair,info,nil
}

// VerifyPeerCertificates checks an explicitly supplied leaf-first chain.
// It is used for client certificate enrollment and live mTLS admission,
// not for trusting an unverified client-supplied fingerprint.
func VerifyPeerCertificates(certs []*x509.Certificate,roots *x509.CertPool,usage string,names []string,now time.Time)(CertificateInfo,error){
	var info CertificateInfo
	if roots==nil||len(certs)==0||len(certs)>MaxChain||certs[0]==nil||certs[0].IsCA{return info,ErrInvalid}
	leaf:=certs[0]
	var keyUsage x509.ExtKeyUsage
	switch usage{
	case "server":
		keyUsage=x509.ExtKeyUsageServerAuth
		if len(names)==0||len(names)>16{return info,ErrInvalid}
	case "client":
		keyUsage=x509.ExtKeyUsageClientAuth
		if len(names)!=0{return info,ErrInvalid}
	default:return info,ErrInvalid
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature==0||!slices.Contains(leaf.ExtKeyUsage,keyUsage){return info,ErrInvalid}
	intermediates:=x509.NewCertPool()
	seen:=make(map[[32]byte]bool)
	total:=0
	for i,c:=range certs{
		if c==nil||!safePublicKey(c.PublicKey)||!safeSignature(c.SignatureAlgorithm)||!inTime(c,now){return info,ErrInvalid}
		total+=len(c.Raw);hash:=sha256.Sum256(c.Raw)
		if total>MaxMaterial||seen[hash]{return info,ErrInvalid};seen[hash]=true
		if i>0{
			if certs[i-1].CheckSignatureFrom(c)!=nil{return info,ErrInvalid}
			intermediates.AddCert(c)
		}
	}
	if _,err:=leaf.Verify(x509.VerifyOptions{Roots:roots,Intermediates:intermediates,CurrentTime:now,KeyUsages:[]x509.ExtKeyUsage{keyUsage}});err!=nil{return info,ErrInvalid}
	for _,name:=range names{if leaf.VerifyHostname(name)!=nil{return info,ErrInvalid}}
	fp:=sha256.Sum256(leaf.Raw)
	return CertificateInfo{SHA256:hex.EncodeToString(fp[:]),NotBefore:leaf.NotBefore.Unix(),NotAfter:leaf.NotAfter.Unix(),ChainLength:len(certs)},nil
}
