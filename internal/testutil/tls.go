// Package testutil contains disposable certificate fixtures for tests only.
package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

type CA struct {
	PEM string
	Cert *x509.Certificate
	key *ecdsa.PrivateKey
}

func serial(t testing.TB)*big.Int{
	t.Helper()
	n,e:=rand.Int(rand.Reader,new(big.Int).Lsh(big.NewInt(1),120));if e!=nil{t.Fatal(e)}
	return n.Add(n,big.NewInt(1))
}

func NewCA(t testing.TB,now time.Time,name string)CA{
	t.Helper()
	key,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if e!=nil{t.Fatal(e)}
	template:=&x509.Certificate{SerialNumber:serial(t),Subject:pkix.Name{CommonName:name},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(365*24*time.Hour),BasicConstraintsValid:true,IsCA:true,KeyUsage:x509.KeyUsageCertSign|x509.KeyUsageCRLSign}
	raw,e:=x509.CreateCertificate(rand.Reader,template,template,&key.PublicKey,key);if e!=nil{t.Fatal(e)}
	cert,e:=x509.ParseCertificate(raw);if e!=nil{t.Fatal(e)}
	return CA{PEM:string(pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:raw})),Cert:cert,key:key}
}

func(c CA) Issue(t testing.TB,now time.Time,usage x509.ExtKeyUsage,host string,expires time.Time)(certPEM,keyPEM string){
	t.Helper()
	key,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if e!=nil{t.Fatal(e)}
	leaf:=&x509.Certificate{SerialNumber:serial(t),Subject:pkix.Name{CommonName:host},NotBefore:now.Add(-time.Hour),NotAfter:expires,BasicConstraintsValid:true,KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{usage}}
	if ip:=net.ParseIP(host);ip!=nil{leaf.IPAddresses=[]net.IP{ip}}else if host!=""{leaf.DNSNames=[]string{host}}
	raw,e:=x509.CreateCertificate(rand.Reader,leaf,c.Cert,&key.PublicKey,c.key);if e!=nil{t.Fatal(e)}
	der,e:=x509.MarshalPKCS8PrivateKey(key);if e!=nil{t.Fatal(e)};defer clear(der)
	return string(pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:raw})),string(pem.EncodeToMemory(&pem.Block{Type:"PRIVATE KEY",Bytes:der}))
}

func PairJSON(t testing.TB,certPEM,keyPEM string)[]byte{
	t.Helper()
	b,e:=json.Marshal(map[string]string{"certificate_pem":certPEM,"private_key_pem":keyPEM});if e!=nil{t.Fatal(e)};return b
}

func StringJSON(t testing.TB,value string)[]byte{
	t.Helper()
	b,e:=json.Marshal(value);if e!=nil{t.Fatal(e)};return b
}
