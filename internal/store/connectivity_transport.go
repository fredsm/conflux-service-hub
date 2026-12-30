package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
	"github.com/fredsm/conflux-service-hub/internal/transport"
)

func(t *tlsValidator) keypair(ctx context.Context,id,usage string)(tls.Certificate,error){
	if err:=ctx.Err();err!=nil{return tls.Certificate{},err}
	d,ok:=t.defs[id]
	if !ok||d.Certificate==nil||d.Certificate.Usage!=usage{return tls.Certificate{},connectivity.ErrTLSMaterial}
	p:=d.Certificate
	trust,err:=t.trust(ctx,p.TrustProfileID);if err!=nil{return tls.Certificate{},err}
	raw,err:=t.vault.loadPinnedTLS(ctx,t.tx,p.Material,"tls-keypair",t.now);if err!=nil{return tls.Certificate{},err};defer clear(raw)
	pair,_,err:=tlsmaterial.ValidatedKeypair(raw,trust.pool,p.Usage,p.Names,t.now)
	if err!=nil{return tls.Certificate{},connectivity.ErrTLSMaterial}
	return pair,nil
}

// Inbound TLS snapshots use an explicitly private CA set for client identity.
// A general public CA store is not an acceptable mTLS identity trust boundary.
func(t *tlsValidator) clientTrust(ctx context.Context,id string)(tlsTrust,error){
	d,ok:=t.defs[id]
	if !ok||d.Trust==nil||d.Trust.Mode!="custom"{return tlsTrust{},connectivity.ErrTLSMaterial}
	return t.trust(ctx,id)
}

// BuildInboundTLS returns only a validated runtime snapshot to trusted local
// callers. It does not bind a socket or expose keys through management APIs.
func(v *Vault) BuildInboundTLS(ctx context.Context,listenerID string,now time.Time)(*tls.Config,error){
	tx,err:=v.s.db.BeginTx(ctx,nil);if err!=nil{return nil,err};defer tx.Rollback()
	t,err:=newTLSValidator(ctx,v,tx,nil,now);if err!=nil{return nil,err}
	cfg,err:=t.inboundTLS(ctx,listenerID);if err!=nil{return nil,err}
	if err=tx.Commit();err!=nil{return nil,err}
	return cfg,nil
}

func(t *tlsValidator) inboundTLS(ctx context.Context,listenerID string)(*tls.Config,error){
	d,ok:=t.defs[listenerID]
	if !ok||d.Listener==nil||(d.Listener.Protocol!="https"&&d.Listener.Protocol!=connectivity.TCPProtocol&&d.Listener.Protocol!=connectivity.ForwardProxyProtocol)||d.Listener.CertificateProfileID==""{return nil,connectivity.ErrTLSMaterial}
	l:=d.Listener
	pair,err:=t.keypair(ctx,l.CertificateProfileID,"server");if err!=nil{return nil,err}
	var pool *x509.CertPool
	if l.ClientTrustProfileID!=""{
		trust,err:=t.clientTrust(ctx,l.ClientTrustProfileID);if err!=nil{return nil,err};pool=trust.pool
	}
	cfg,err:=transport.InboundTLS(pair,t.defs[l.CertificateProfileID].Certificate.Names,pool)
 if err==nil&&l.Protocol==connectivity.TCPProtocol{cfg.NextProtos=nil}
 return cfg,err
}

// BuildUpstreamClient returns an origin/egress-scoped HTTP client using the
// pinned upstream TLS profiles. It does not make a network connection.
// The future runtime must replace snapshots when settings or material change.
func(v *Vault) BuildUpstreamClient(ctx context.Context,upstreamID string,protected []netip.AddrPort,now time.Time)(*http.Client,error){
	tx,err:=v.s.db.BeginTx(ctx,nil);if err!=nil{return nil,err};defer tx.Rollback()
	t,err:=newTLSValidator(ctx,v,tx,nil,now);if err!=nil{return nil,err}
	client,err:=t.upstreamClient(ctx,upstreamID,protected);if err!=nil{return nil,err}
	if err=tx.Commit();err!=nil{client.CloseIdleConnections();return nil,err}
	return client,nil
}

func(t *tlsValidator) upstreamClient(ctx context.Context,upstreamID string,protected []netip.AddrPort)(*http.Client,error){
	d,ok:=t.defs[upstreamID]
	if !ok||d.Upstream==nil{return nil,connectivity.ErrReference}
	u:=*d.Upstream
	origin,err:=url.Parse(u.Origin);if err!=nil{return nil,connectivity.ErrInvalid}
	var tlsCfg *tls.Config
	if origin.Scheme=="https"{
		var roots *x509.CertPool
		if u.TrustProfileID!=""{
			trust,err:=t.trust(ctx,u.TrustProfileID);if err!=nil{return nil,err};roots=trust.pool
		}else{
			roots,_,err=tlsmaterial.BuildTrust("system",nil,t.now);if err!=nil{return nil,connectivity.ErrTLSMaterial}
		}
		var pair *tls.Certificate
		if u.ClientCertificateProfileID!=""{
			keypair,err:=t.keypair(ctx,u.ClientCertificateProfileID,"client");if err!=nil{return nil,err};pair=&keypair
		}
		tlsCfg,err=transport.OutboundTLS(origin.Hostname(),roots,pair);if err!=nil{return nil,err}
	}
	client,err:=transport.UpstreamClient(u,tlsCfg,protected,nil);if err!=nil{return nil,err}
	if transport.HTTP3UpstreamSelected(ctx){
		var clientTrust string
		if cert:=t.defs[u.ClientCertificateProfileID].Certificate;cert!=nil{clientTrust=cert.TrustProfileID}
		generation:=fmt.Sprintf("%d/%d/%d/%d",t.revisions[upstreamID],t.revisions[u.TrustProfileID],t.revisions[u.ClientCertificateProfileID],t.revisions[clientTrust])
		if err=transport.ApplyHTTP3UpstreamVersion(ctx,upstreamID,u,client,generation);err!=nil{client.CloseIdleConnections();return nil,err}
	}
	return client,nil
}
