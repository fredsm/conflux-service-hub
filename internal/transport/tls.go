// Package transport builds scoped service transport snapshots. It never owns
// production listeners; listener reservation/lifecycle is wired separately.
package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
)

var ErrTLS = errors.New("service TLS configuration or peer rejected")

func baseTLS() *tls.Config {
	return &tls.Config{
		MinVersion:tls.VersionTLS12,
		CipherSuites:[]uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		NextProtos:[]string{"http/1.1"},
		SessionTicketsDisabled:true,
	}
}

// InboundTLS requires a validated server identity. Client trust is optional;
// when supplied, native TLS requires and verifies the client certificate.
// Policy authorization is a separate request admission gate.
func InboundTLS(pair tls.Certificate,names []string,clients *x509.CertPool)(*tls.Config,error){
	if pair.Leaf==nil||pair.PrivateKey==nil||len(pair.Certificate)==0||len(names)==0{return nil,ErrTLS}
	allowed:=make(map[string]bool,len(names))
	allowNoSNI:=false
	for _,name:=range names{
		if pair.Leaf.VerifyHostname(name)!=nil{return nil,ErrTLS}
		allowed[strings.ToLower(name)]=true
		if ip,e:=netip.ParseAddr(name);e==nil&&ip.IsValid(){allowNoSNI=true}
	}
	cfg:=baseTLS()
	cfg.Certificates=[]tls.Certificate{pair}
	// One explicitly named certificate per listener at this checkpoint.
	// IP clients omit SNI; only permit omission if an IP was declared.
	cfg.GetConfigForClient=func(hello *tls.ClientHelloInfo)(*tls.Config,error){
		if hello.ServerName==""&&allowNoSNI{return nil,nil}
		if !allowed[strings.ToLower(hello.ServerName)]{return nil,ErrTLS}
		return nil,nil
	}
	if clients!=nil{
		cfg.ClientCAs=clients.Clone()
		cfg.ClientAuth=tls.RequireAndVerifyClientCert
		cfg.VerifyConnection=func(state tls.ConnectionState)error{
			if len(state.VerifiedChains)==0{return ErrTLS}
			if _,err:=tlsmaterial.VerifyPeerCertificates(state.PeerCertificates,cfg.ClientCAs,"client",nil,time.Now());err!=nil{return ErrTLS}
			return nil
		}
	}
	return cfg,nil
}

// OutboundTLS uses native mandatory chain/hostname verification. No insecure
// mode, custom verification bypass, proxy-controlled hostname or TLS resumption.
func OutboundTLS(host string,roots *x509.CertPool,client *tls.Certificate)(*tls.Config,error){
	if host==""||roots==nil{return nil,ErrTLS}
	cfg:=baseTLS()
	cfg.ServerName=host
	cfg.RootCAs=roots.Clone()
	if client!=nil{
		if client.Leaf==nil||client.PrivateKey==nil||len(client.Certificate)==0{return nil,ErrTLS}
		cfg.Certificates=[]tls.Certificate{*client}
	}
	return cfg,nil
}
