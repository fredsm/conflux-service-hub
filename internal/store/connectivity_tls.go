package store

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

// loadPinnedTLS is local to the typed configuration validator. It cannot be
// called by HTTP handlers or arbitrary Flux principals to decrypt a record.
func (v *Vault) loadPinnedTLS(ctx context.Context, tx *sql.Tx, ref connectivity.VaultVersionRef, kind string, now time.Time) ([]byte,error) {
	id,ok:=ref.ID()
	if !ok { return nil,connectivity.ErrTLSMaterial }
	rec,err:=getVault(ctx,tx,id)
	if errors.Is(err,ErrNotFound) { return nil,connectivity.ErrTLSMaterial }
	if err!=nil { return nil,err }
	if rec.Type!=kind || !rec.Enabled || (rec.ExpiresAt!=nil && *rec.ExpiresAt<=now.Unix()) || ref.Version>rec.Version { return nil,connectivity.ErrTLSMaterial }
	var kv int64
	var nonce,ct,fp []byte
	err=tx.QueryRowContext(ctx,"SELECT r.key_version,r.nonce,r.ciphertext,k.fingerprint FROM vault_records r JOIN vault_keys k ON k.version=r.key_version WHERE r.id=? AND r.version=?",id,ref.Version).Scan(&kv,&nonce,&ct,&fp)
	if errors.Is(err,sql.ErrNoRows) { return nil,connectivity.ErrTLSMaterial }
	if err!=nil { return nil,err }
	key,err:=v.keys.Load(kv,fp)
	if err!=nil { return nil,connectivity.ErrTLSMaterial }
	defer clear(key)
	value,err:=vault.Open(key,id,rec.Type,ref.Version,kv,nonce,ct)
	if err!=nil { return nil,connectivity.ErrTLSMaterial }
	return value,nil
}

type tlsTrust struct {
	pool *x509.CertPool
	info tlsmaterial.TrustInfo
}

type tlsValidator struct {
	vault *Vault
	tx *sql.Tx
	now time.Time
	defs map[string]connectivity.Definition
	revisions map[string]int64
	trusts map[string]tlsTrust
	certs map[string]tlsmaterial.CertificateInfo
}

func newTLSValidator(ctx context.Context,v *Vault,tx *sql.Tx, replacement *connectivity.Definition,now time.Time)(*tlsValidator,error){
	records,err:=listConnectivity(ctx,tx,"",connectivity.MaxDefinitions+1)
	if err!=nil{return nil,err}
	if len(records)>connectivity.MaxDefinitions{return nil,connectivity.ErrInvalid}
	defs:=make(map[string]connectivity.Definition,len(records)+1)
	revisions:=make(map[string]int64,len(records))
	for _,record:=range records{defs[record.Definition.ID]=record.Definition;revisions[record.Definition.ID]=record.Revision}
	if replacement!=nil{defs[replacement.ID]=*replacement}
	return &tlsValidator{vault:v,tx:tx,now:now,defs:defs,revisions:revisions,trusts:make(map[string]tlsTrust),certs:make(map[string]tlsmaterial.CertificateInfo)},nil
}

func(t *tlsValidator) trust(ctx context.Context,id string)(tlsTrust,error){
	if err:=ctx.Err();err!=nil{return tlsTrust{},err}
	if cached,ok:=t.trusts[id];ok{return cached,nil}
	d,ok:=t.defs[id]
	if !ok||d.Kind!=connectivity.TrustKind||d.Trust==nil{return tlsTrust{},connectivity.ErrTLSMaterial}
	var bundles [][]byte
	defer func(){for _,b:=range bundles{clear(b)}}()
	for _,ref:=range d.Trust.Authorities{
		raw,err:=t.vault.loadPinnedTLS(ctx,t.tx,ref,"certificate",t.now)
		if err!=nil{return tlsTrust{},err}
		var pemText string
		err=json.Unmarshal(raw,&pemText)
		clear(raw)
		if err!=nil{return tlsTrust{},connectivity.ErrTLSMaterial}
		bundles=append(bundles,[]byte(pemText))
	}
	pool,info,err:=tlsmaterial.BuildTrust(d.Trust.Mode,bundles,t.now)
	if err!=nil{return tlsTrust{},connectivity.ErrTLSMaterial}
	result:=tlsTrust{pool:pool,info:info}
	t.trusts[id]=result
	return result,nil
}

func(t *tlsValidator) certificate(ctx context.Context,id string)(tlsmaterial.CertificateInfo,error){
	if err:=ctx.Err();err!=nil{return tlsmaterial.CertificateInfo{},err}
	if cached,ok:=t.certs[id];ok{return cached,nil}
	d,ok:=t.defs[id]
	if !ok||d.Kind!=connectivity.CertificateKind||d.Certificate==nil{return tlsmaterial.CertificateInfo{},connectivity.ErrTLSMaterial}
	p:=d.Certificate
	trust,err:=t.trust(ctx,p.TrustProfileID)
	if err!=nil{return tlsmaterial.CertificateInfo{},err}
	raw,err:=t.vault.loadPinnedTLS(ctx,t.tx,p.Material,"tls-keypair",t.now)
	if err!=nil{return tlsmaterial.CertificateInfo{},err}
	defer clear(raw)
	info,err:=tlsmaterial.VerifyKeypair(raw,trust.pool,p.Usage,p.Names,t.now)
	if err!=nil{return tlsmaterial.CertificateInfo{},connectivity.ErrTLSMaterial}
	t.certs[id]=info
	return info,nil
}

func(v *Vault) validateTLSChange(ctx context.Context,tx *sql.Tx,d connectivity.Definition,now time.Time)error{
	t,err:=newTLSValidator(ctx,v,tx,&d,now)
	if err!=nil{return err}
	if d.Certificate!=nil{_,err=t.certificate(ctx,d.ID);return err}
	if d.Trust!=nil{
		if _,err=t.trust(ctx,d.ID);err!=nil{return err}
		if d.Trust.Mode!="custom"{
			var count int
			if err=tx.QueryRowContext(ctx,"SELECT EXISTS(SELECT 1 FROM client_certificates WHERE trust_profile_id=? AND revoked_at IS NULL AND expires_at>?)",d.ID,now.Unix()).Scan(&count);err!=nil{return err}
			if count>0{return connectivity.ErrTLSMaterial}
		}
		// Replacing a trust profile must not invalidate any existing
		// certificate profile. Stage a new profile or overlap roots first.
		for _,other:=range t.defs{
			if other.Listener!=nil&&other.Listener.ClientTrustProfileID==d.ID&&d.Trust.Mode!="custom"{return connectivity.ErrTLSMaterial}
			if other.Certificate!=nil&&other.Certificate.TrustProfileID==d.ID{
				if _,err=t.certificate(ctx,other.ID);err!=nil{return err}
			}
		}
		return nil
	}
	if d.Listener!=nil&&d.Listener.ClientTrustProfileID!=""{
		if _,err=t.clientTrust(ctx,d.Listener.ClientTrustProfileID);err!=nil{return err}
	}
	for _,ref:=range d.ProfileReferences(){
		switch ref.Kind{
		case connectivity.TrustKind:
			if _,err=t.trust(ctx,ref.ID);err!=nil{return err}
		case connectivity.CertificateKind:
			if _,err=t.certificate(ctx,ref.ID);err!=nil{return err}
		default:return connectivity.ErrTLSMaterial
		}
	}
	return nil
}

type TLSProfileStatus struct {
	ID string `json:"id"`
	Kind string `json:"kind"`
	Revision int64 `json:"revision"`
	Valid bool `json:"valid"`
	Code string `json:"code"`
	Certificate *tlsmaterial.CertificateInfo `json:"certificate,omitempty"`
	Trust *tlsmaterial.TrustInfo `json:"trust,omitempty"`
}

// ConnectivityTLSStatus exposes only bounded, public certificate metadata.
// It revalidates current time and Vault enablement on every call; a successful
// result is not a running listener, nor permission to serve traffic.
func(v *Vault) ConnectivityTLSStatus(ctx context.Context,id string,now time.Time)(TLSProfileStatus,error){
	var out TLSProfileStatus
	tx,err:=v.s.db.BeginTx(ctx,nil)
	if err!=nil{return out,err}
	defer tx.Rollback()
	rec,err:=getConnectivity(ctx,tx,id)
	if err!=nil{return out,err}
	d:=rec.Definition
	out=TLSProfileStatus{ID:id,Kind:d.Kind,Revision:rec.Revision,Code:"tls_material_invalid"}
	t,err:=newTLSValidator(ctx,v,tx,nil,now)
	if err!=nil{return out,err}
	switch d.Kind{
	case connectivity.TrustKind:
		var trust tlsTrust
		trust,err=t.trust(ctx,id)
		if err==nil{out.Trust=&trust.info}
	case connectivity.CertificateKind:
		var info tlsmaterial.CertificateInfo
		info,err=t.certificate(ctx,id)
		if err==nil{out.Certificate=&info}
	default:return out,connectivity.ErrInvalid
	}
	if err!=nil&&!errors.Is(err,connectivity.ErrTLSMaterial){return out,err}
	if err==nil{out.Valid=true;out.Code="valid"}
	if err=tx.Commit();err!=nil{return TLSProfileStatus{},err}
	return out,nil
}

func connectivityVaultReferenced(ctx context.Context,tx *sql.Tx,id string)(bool,error){
	records,err:=listConnectivity(ctx,tx,"",connectivity.MaxDefinitions+1)
	if err!=nil{return false,err}
	if len(records)>connectivity.MaxDefinitions{return false,connectivity.ErrInvalid}
	for _,record:=range records{
		for _,ref:=range record.Definition.VaultReferences(){
			if refID,ok:=ref.ID();ok&&refID==id{return true,nil}
		}
	}
	return false,nil
}
