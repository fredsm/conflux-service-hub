package store

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
)

type ClientCertificate struct{
	Fingerprint string `json:"fingerprint"`
	ClientID string `json:"client_id"`
	Label string `json:"label"`
	TrustProfileID string `json:"trust_profile_id"`
	Scopes []security.Scope `json:"scopes"`
	CreatedAt int64 `json:"created_at"`
	ExpiresAt int64 `json:"expires_at"`
	CertificateNotAfter int64 `json:"certificate_not_after"`
	RevokedAt *int64 `json:"revoked_at,omitempty"`
	LastUsedAt *int64 `json:"last_used_at,omitempty"`
}

type ClientCertificateEnrollment struct{
	Label string `json:"label"`
	TrustProfileID string `json:"trust_profile_id"`
	CertificatePEM string `json:"certificate_pem"`
	Scopes []security.Scope `json:"scopes"`
}

func validFingerprint(fp string)bool{
	if len(fp)!=64||fp!=strings.ToLower(fp){return false}
	b,err:=hex.DecodeString(fp)
	return err==nil&&len(b)==32
}

func serviceScope(s security.Scope)bool{
	return s.Valid()&&(strings.HasPrefix(s.Resource,"flux:")||strings.HasPrefix(s.Resource,"resource:"))
}

func validCertificateScopes(scopes []security.Scope)bool{
	if !security.ValidScopes(scopes){return false}
	for _,s:=range scopes{if !serviceScope(s){return false}}
	return true
}

const clientCertificateColumns="fingerprint,client_id,label,trust_profile_id,scopes,created_at,expires_at,certificate_not_after,revoked_at,last_used_at"

func scanClientCertificate(row interface{Scan(...any)error})(ClientCertificate,error){
	var out ClientCertificate
	var raw []byte
	err:=row.Scan(&out.Fingerprint,&out.ClientID,&out.Label,&out.TrustProfileID,&raw,&out.CreatedAt,&out.ExpiresAt,&out.CertificateNotAfter,&out.RevokedAt,&out.LastUsedAt)
	if errors.Is(err,sql.ErrNoRows){return out,ErrNotFound}
	if err!=nil{return out,err}
	if !validFingerprint(out.Fingerprint)||!connectivity.ValidID(out.TrustProfileID)||json.Unmarshal(raw,&out.Scopes)!=nil||!validCertificateScopes(out.Scopes){return out,ErrClientInvalid}
	return out,nil
}

// EnrollClientCertificate registers an already issued leaf certificate and
// optional intermediates (public PEM only). The leaf must chain to the named
// private trust profile. Fingerprints cannot ever be reused or transferred.
func(v *Vault) EnrollClientCertificate(ctx context.Context,a SessionActor,clientID string,in ClientCertificateEnrollment,ttl time.Duration,now time.Time)(ClientCertificate,error){
	var out ClientCertificate
	if !connectivity.ValidID(clientID)||!connectivity.ValidID(in.TrustProfileID)||!validCredential(in.Label,in.Scopes,ttl)||!validCertificateScopes(in.Scopes)||len(in.CertificatePEM)>tlsmaterial.MaxMaterial{return out,ErrClientInvalid}
	tx,err:=v.s.db.BeginTx(ctx,nil);if err!=nil{return out,err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.ClientWrite,true,now);err!=nil{return out,err}
	client,err:=clientByID(ctx,tx,clientID);if err!=nil{return out,err};if !client.Enabled{return out,ErrClientConflict}
	t,err:=newTLSValidator(ctx,v,tx,nil,now);if err!=nil{return out,err}
	trust,err:=t.clientTrust(ctx,in.TrustProfileID)
	if errors.Is(err,connectivity.ErrTLSMaterial){return out,ErrClientInvalid};if err!=nil{return out,err}
	certs,err:=tlsmaterial.ParseCertificates([]byte(in.CertificatePEM));if err!=nil{return out,ErrClientInvalid}
	info,err:=tlsmaterial.VerifyPeerCertificates(certs,trust.pool,"client",nil,now);if err!=nil{return out,ErrClientInvalid}
	expires:=min(info.NotAfter,now.Add(ttl).Unix())
	if expires-now.Unix()<60{return out,ErrClientInvalid}
	var count int
	if err=tx.QueryRowContext(ctx,"SELECT count(*) FROM client_certificates WHERE client_id=? AND revoked_at IS NULL AND expires_at>?",clientID,now.Unix()).Scan(&count);err!=nil{return out,err}
	if count>=16{return out,ErrClientConflict}
	if err=tx.QueryRowContext(ctx,"SELECT count(*) FROM client_certificates WHERE fingerprint=?",info.SHA256).Scan(&count);err!=nil{return out,err}
	if count!=0{return out,ErrClientConflict}
	raw,err:=json.Marshal(in.Scopes);if err!=nil{return out,err}
	out=ClientCertificate{Fingerprint:info.SHA256,ClientID:clientID,Label:in.Label,TrustProfileID:in.TrustProfileID,Scopes:in.Scopes,CreatedAt:now.Unix(),ExpiresAt:expires,CertificateNotAfter:info.NotAfter}
	if _,err=tx.ExecContext(ctx,"INSERT INTO client_certificates(fingerprint,client_id,label,trust_profile_id,scopes,created_at,expires_at,certificate_not_after) VALUES(?,?,?,?,?,?,?,?)",out.Fingerprint,clientID,out.Label,out.TrustProfileID,raw,out.CreatedAt,out.ExpiresAt,out.CertificateNotAfter);err!=nil{return out,err}
	if err=audit(ctx,tx,now,"human",a.UserID,"client.certificate.enroll",out.Fingerprint,"success");err!=nil{return out,err}
	if err=tx.Commit();err!=nil{return ClientCertificate{},err}
	return out,nil
}

func(s *Store) ListClientCertificates(ctx context.Context,clientID,after string,limit int)([]ClientCertificate,error){
	if _,err:=s.Client(ctx,clientID);err!=nil{return nil,err}
	rows,err:=s.db.QueryContext(ctx,"SELECT "+clientCertificateColumns+" FROM client_certificates WHERE client_id=? AND fingerprint>? ORDER BY fingerprint LIMIT ?",clientID,after,boundedLimit(limit))
	if err!=nil{return nil,err};defer rows.Close()
	out:=[]ClientCertificate{}
	for rows.Next(){r,e:=scanClientCertificate(rows);if e!=nil{return nil,e};out=append(out,r)}
	return out,rows.Err()
}

func(s *Store) RevokeClientCertificate(ctx context.Context,a SessionActor,clientID,fp string,now time.Time)error{
	if !validFingerprint(fp){return ErrClientInvalid}
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.ClientWrite,true,now);err!=nil{return err}
	if _,err=scanClientCertificate(tx.QueryRowContext(ctx,"SELECT "+clientCertificateColumns+" FROM client_certificates WHERE fingerprint=? AND client_id=?",fp,clientID));err!=nil{return err}
	if _,err=tx.ExecContext(ctx,"UPDATE client_certificates SET revoked_at=COALESCE(revoked_at,?) WHERE fingerprint=? AND client_id=?",now.Unix(),fp,clientID);err!=nil{return err}
	if err=audit(ctx,tx,now,"human",a.UserID,"client.certificate.revoke",fp,"success");err!=nil{return err}
	return tx.Commit()
}

// AuthorizeMTLS accepts only TLS state obtained by the server from a completed
// native, mutually authenticated connection. listenerID and the resource/action
// must be resolved by server routing, never by caller headers. Current trust,
// certificate expiry, client enablement, credential binding/scope and policy
// are checked again on every admission, including long-lived connections.
func(v *Vault) AuthorizeMTLS(ctx context.Context,listenerID string,state tls.ConnectionState,request security.AccessRequest,now time.Time)(security.Principal,security.Decision,error){
	var p security.Principal
	denied:=func(reason string)(security.Principal,security.Decision,error){return p,security.Decision{Allowed:false,Reason:reason},nil}
	if !request.Valid()||!serviceScope(request.Scope)||!state.HandshakeComplete||state.Version<tls.VersionTLS12||len(state.VerifiedChains)==0||len(state.PeerCertificates)==0||state.DidResume{return denied("invalid_peer")}
	tx,err:=v.s.db.BeginTx(ctx,nil);if err!=nil{return p,security.Decision{},err};defer tx.Rollback()
	t,err:=newTLSValidator(ctx,v,tx,nil,now);if err!=nil{return p,security.Decision{},err}
	p,decision,err:=t.authorizeMTLS(ctx,listenerID,state,request);if err!=nil{return security.Principal{},security.Decision{},err}
	if err=tx.Commit();err!=nil{return security.Principal{},security.Decision{},err}
	return p,decision,nil
}

func(t *tlsValidator) authorizeMTLS(ctx context.Context,listenerID string,state tls.ConnectionState,request security.AccessRequest)(security.Principal,security.Decision,error){
	var p security.Principal
	denied:=func(reason string)(security.Principal,security.Decision,error){return p,security.Decision{Allowed:false,Reason:reason},nil}
	if !request.Valid()||!serviceScope(request.Scope)||!state.HandshakeComplete||state.Version<tls.VersionTLS12||len(state.VerifiedChains)==0||len(state.PeerCertificates)==0||state.DidResume{return denied("invalid_peer")}
	tx,now:=t.tx,t.now
	var err error
	d,ok:=t.defs[listenerID]
	if !ok||d.Listener==nil||d.Listener.ClientTrustProfileID==""||d.Listener.CertificateProfileID==""{return denied("invalid_peer")}
 l:=d.Listener
 switch request.Method {
 case security.TCPConnectMethod:
  if l.Protocol!=connectivity.TCPProtocol{return denied("invalid_peer")}
 case security.ProxyConnectMethod:
  if l.Protocol!=connectivity.ForwardProxyProtocol||state.NegotiatedProtocol=="socks5"{return denied("invalid_peer")}
 case security.SOCKS5ConnectMethod:
  if l.Protocol!=connectivity.ForwardProxyProtocol||state.NegotiatedProtocol!="socks5"{return denied("invalid_peer")}
 default:
  if l.Protocol!="https"&&!(l.Protocol==connectivity.ForwardProxyProtocol&&request.Scope.Action=="invoke"){return denied("invalid_peer")}
 }
 if l.Protocol==connectivity.ForwardProxyProtocol&&(l.Network==nil||request.Scope.Resource!="flux:"+l.Network.FluxID){return denied("invalid_peer")}
	if _,err=t.certificate(ctx,l.CertificateProfileID);errors.Is(err,connectivity.ErrTLSMaterial){return denied("invalid_peer")}else if err!=nil{return p,security.Decision{},err}
	trust,err:=t.clientTrust(ctx,l.ClientTrustProfileID)
	if errors.Is(err,connectivity.ErrTLSMaterial){return denied("invalid_peer")};if err!=nil{return p,security.Decision{},err}
	info,err:=tlsmaterial.VerifyPeerCertificates(state.PeerCertificates,trust.pool,"client",nil,now)
	if err!=nil{return denied("invalid_peer")}
	cred,err:=scanClientCertificate(tx.QueryRowContext(ctx,"SELECT "+clientCertificateColumns+" FROM client_certificates WHERE fingerprint=?",info.SHA256))
	if errors.Is(err,ErrNotFound){return denied("invalid_credential")};if err!=nil{return p,security.Decision{},err}
	client,err:=clientByID(ctx,tx,cred.ClientID);if err!=nil{return p,security.Decision{},err}
	if !client.Enabled||cred.TrustProfileID!=l.ClientTrustProfileID||cred.RevokedAt!=nil||cred.ExpiresAt<=now.Unix()||cred.CreatedAt>now.Unix(){return denied("invalid_credential")}
	p=security.Principal{Kind:security.Client,ID:client.ID}
	decision:=security.Decision{Allowed:false,Reason:"scope_denied"}
	if security.HasScope(cred.Scopes,request.Scope){
		decision,err=evaluateClientPolicies(ctx,tx,client.ID,request);if err!=nil{return security.Principal{},security.Decision{},err}
	}
	if !decision.Allowed{
		if err=audit(ctx,tx,now,"client",client.ID,"client.certificate.access",cred.Fingerprint,"denied");err!=nil{return security.Principal{},security.Decision{},err}
	}else if cred.LastUsedAt==nil||now.Unix()-*cred.LastUsedAt>=60{
		if _,err=tx.ExecContext(ctx,"UPDATE client_certificates SET last_used_at=? WHERE fingerprint=?",now.Unix(),cred.Fingerprint);err!=nil{return security.Principal{},security.Decision{},err}
		if _,err=tx.ExecContext(ctx,"UPDATE client_identities SET last_used_at=? WHERE id=?",now.Unix(),client.ID);err!=nil{return security.Principal{},security.Decision{},err}
	}
	return p,decision,nil
}
