package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/storage"
	"github.com/fredsm/conflux-service-hub/internal/vault"
	"golang.org/x/crypto/ssh"
)

type SSHKeyEnrollment struct {
	Label string `json:"label"`
	PublicKey string `json:"public_key"`
	Scopes []security.Scope `json:"scopes"`
}
type SSHKey struct {
	Fingerprint string `json:"fingerprint"`
	ClientID string `json:"client_id"`
	Label string `json:"label"`
	PublicKey string `json:"public_key"`
	Scopes []security.Scope `json:"scopes"`
	CreatedAt int64 `json:"created_at"`
	ExpiresAt int64 `json:"expires_at"`
	RevokedAt *int64 `json:"revoked_at,omitempty"`
	LastUsedAt *int64 `json:"last_used_at,omitempty"`
}
func SSHFingerprint(k ssh.PublicKey)string{
	h:=sha256.Sum256(k.Marshal());return hex.EncodeToString(h[:])
}
func sshScopes(scopes []security.Scope)bool{
	if !security.ValidScopes(scopes){return false}
	for _,s:=range scopes{if !strings.HasPrefix(s.Resource,"flux:")||(s.Action!="read"&&s.Action!="write"){return false}}
	return true
}
const sshColumns="fingerprint,client_id,label,public_key,scopes,created_at,expires_at,revoked_at,last_used_at"
func scanSSH(row interface{Scan(...any)error})(SSHKey,error){
	var k SSHKey;var raw,scopes []byte
	e:=row.Scan(&k.Fingerprint,&k.ClientID,&k.Label,&raw,&scopes,&k.CreatedAt,&k.ExpiresAt,&k.RevokedAt,&k.LastUsedAt)
	if errors.Is(e,sql.ErrNoRows){return k,ErrNotFound};if e!=nil{return k,e}
	pub,e:=ssh.ParsePublicKey(raw)
	if e!=nil||pub.Type()!=ssh.KeyAlgoED25519||SSHFingerprint(pub)!=k.Fingerprint||json.Unmarshal(scopes,&k.Scopes)!=nil||!sshScopes(k.Scopes){return k,ErrClientInvalid}
	k.PublicKey=strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)));return k,nil
}
func(s *Store) EnrollSSHKey(ctx context.Context,a SessionActor,id string,in SSHKeyEnrollment,ttl time.Duration,now time.Time)(SSHKey,error){
	var out SSHKey
	if !validCredential(in.Label,in.Scopes,ttl)||!sshScopes(in.Scopes)||len(in.PublicKey)>4096{return out,ErrClientInvalid}
	pub,_,options,rest,e:=ssh.ParseAuthorizedKey([]byte(in.PublicKey))
	if e!=nil||pub.Type()!=ssh.KeyAlgoED25519||len(options)!=0||len(bytes.TrimSpace(rest))!=0{return out,ErrClientInvalid}
	fp:=SSHFingerprint(pub)
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return out,e};defer tx.Rollback()
	if _,e=requireActor(ctx,tx,a,security.ClientWrite,true,now);e!=nil{return out,e}
	client,e:=clientByID(ctx,tx,id);if e!=nil{return out,e};if !client.Enabled{return out,ErrClientConflict}
	var n int
	if e=tx.QueryRowContext(ctx,"SELECT count(*) FROM client_ssh_keys WHERE fingerprint=? OR client_id=?",fp,id).Scan(&n);e!=nil{return out,e}
	if n>=64{return out,ErrClientConflict}
	scopes,e:=json.Marshal(in.Scopes);if e!=nil{return out,e}
	res,e:=tx.ExecContext(ctx,"INSERT INTO client_ssh_keys(fingerprint,client_id,label,public_key,scopes,created_at,expires_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(fingerprint) DO NOTHING",fp,id,in.Label,pub.Marshal(),scopes,now.Unix(),now.Add(ttl).Unix());if e!=nil{return out,e}
	if count,e:=res.RowsAffected();e!=nil||count!=1{return out,ErrClientConflict}
	if e=audit(ctx,tx,now,"human",a.UserID,"client.ssh-key.enroll",fp,"success");e!=nil{return out,e}
	out,e=scanSSH(tx.QueryRowContext(ctx,"SELECT "+sshColumns+" FROM client_ssh_keys WHERE fingerprint=?",fp));if e!=nil{return out,e};return out,tx.Commit()
}
func(s *Store) ListSSHKeys(ctx context.Context,id,after string,limit int)([]SSHKey,error){
	if _,e:=s.Client(ctx,id);e!=nil{return nil,e}
	rows,e:=s.db.QueryContext(ctx,"SELECT "+sshColumns+" FROM client_ssh_keys WHERE client_id=? AND fingerprint>? ORDER BY fingerprint LIMIT ?",id,after,boundedLimit(limit));if e!=nil{return nil,e};defer rows.Close()
	out:=[]SSHKey{};for rows.Next(){key,e:=scanSSH(rows);if e!=nil{return nil,e};out=append(out,key)};return out,rows.Err()
}
func(s *Store) RevokeSSHKey(ctx context.Context,a SessionActor,id,fp string,now time.Time)error{
	if !validFingerprint(fp){return ErrClientInvalid}
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
	if _,e=requireActor(ctx,tx,a,security.ClientWrite,true,now);e!=nil{return e}
	if _,e=scanSSH(tx.QueryRowContext(ctx,"SELECT "+sshColumns+" FROM client_ssh_keys WHERE client_id=? AND fingerprint=?",id,fp));e!=nil{return e}
	if _,e=tx.ExecContext(ctx,"UPDATE client_ssh_keys SET revoked_at=COALESCE(revoked_at,?) WHERE fingerprint=? AND client_id=?",now.Unix(),fp,id);e!=nil{return e}
	if e=audit(ctx,tx,now,"human",a.UserID,"client.ssh-key.revoke",fp,"success");e!=nil{return e};return tx.Commit()
}

type SFTPHostPin struct{ FluxID string;FluxRevision uint64;KeyRef string;KeyVersion,KeyRevision int64 }
func sftpHostTx(ctx context.Context,tx *sql.Tx,p SFTPHostPin,now time.Time)(VaultRecord,flux.FileSettings,error){
	var d flux.Definition;var raw []byte;var rev uint64
	e:=tx.QueryRowContext(ctx,"SELECT revision,definition FROM fluxes WHERE id=?",p.FluxID).Scan(&rev,&raw)
	if e!=nil||rev!=p.FluxRevision||json.Unmarshal(raw,&d)!=nil||!d.Enabled||d.Type!=flux.SFTPType||d.ID!=p.FluxID{return VaultRecord{},flux.FileSettings{},ErrDenied}
	settings,e:=flux.FileSettingsFor(d)
	if e!=nil||settings.HostKeyRef!=p.KeyRef||settings.HostKeyVersion!=p.KeyVersion{return VaultRecord{},settings,ErrDenied}
	r,e:=validateVaultReference(ctx,tx,p.FluxID,p.KeyRef,now)
	if e!=nil||r.Type!="ssh-host-key"||r.Version!=p.KeyVersion||(p.KeyRevision!=0&&r.Revision!=p.KeyRevision){return r,settings,ErrDenied}
	return r,settings,nil
}
func(v *Vault) LoadSFTPHost(ctx context.Context,p SFTPHostPin,now time.Time)(ssh.Signer,SFTPHostPin,error){
	tx,e:=v.s.db.BeginTx(ctx,nil);if e!=nil{return nil,p,e};defer tx.Rollback()
	r,_,e:=sftpHostTx(ctx,tx,p,now);if e!=nil{return nil,p,e}
	var kv int64;var nonce,ct,fp []byte
	if e=tx.QueryRowContext(ctx,"SELECT r.key_version,r.nonce,r.ciphertext,k.fingerprint FROM vault_records r JOIN vault_keys k ON k.version=r.key_version WHERE r.id=? AND r.version=?",r.ID,r.Version).Scan(&kv,&nonce,&ct,&fp);e!=nil{return nil,p,ErrVaultInvalid}
	key,e:=v.keys.Load(kv,fp);if e!=nil{return nil,p,e};defer clear(key)
	value,e:=vault.Open(key,r.ID,r.Type,r.Version,kv,nonce,ct);if e!=nil{return nil,p,e};defer clear(value)
	var pem string;if json.Unmarshal(value,&pem)!=nil{return nil,p,ErrVaultInvalid}
	raw:=[]byte(pem);defer clear(raw)
	signer,e:=ssh.ParsePrivateKey(raw);if e!=nil||signer.PublicKey().Type()!=ssh.KeyAlgoED25519{return nil,p,ErrVaultInvalid}
	p.KeyRevision=r.Revision
	if e=audit(ctx,tx,now,"flux",p.FluxID,"sftp.host-key.load",r.ID,"success");e!=nil{return nil,p,e}
	return signer,p,tx.Commit()
}
func(s *Store) CheckSFTPHost(ctx context.Context,p SFTPHostPin,now time.Time)error{
	if p.KeyRevision<1{return ErrDenied}
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
	if _,_,e=sftpHostTx(ctx,tx,p,now);e!=nil{return e};return tx.Commit()
}
func sftpRequest(id,op string)security.AccessRequest{
	action,method:="read","GET"
	switch op{
	case connectivity.FileCreate,connectivity.FileOverwrite:action,method="write","PUT"
	case connectivity.FileMkdir,connectivity.FileRename,connectivity.FileCopy:action,method="write","POST"
	case connectivity.FileDelete,connectivity.FileRmdir:action,method="write","DELETE"
	}
	return security.AccessRequest{Scope:security.Scope{Resource:"flux:"+id,Action:action},Method:method}
}
func(s *Store) CheckSFTPKey(ctx context.Context,p SFTPHostPin,client,fp string,key ssh.PublicKey,operation string,now time.Time)error{
	if p.KeyRevision<1||!security.ValidPolicyID(client)||!validFingerprint(fp){return ErrDenied}
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
	_,settings,e:=sftpHostTx(ctx,tx,p,now);if e!=nil{return e}
	c,e:=clientByID(ctx,tx,client);if e!=nil||!c.Enabled{return ErrDenied}
	k,e:=scanSSH(tx.QueryRowContext(ctx,"SELECT "+sshColumns+" FROM client_ssh_keys WHERE fingerprint=? AND client_id=?",fp,client))
	if e!=nil||k.RevokedAt!=nil||now.Unix()<k.CreatedAt||now.Unix()>=k.ExpiresAt{return ErrDenied}
	if key!=nil&&(key.Type()!=ssh.KeyAlgoED25519||SSHFingerprint(key)!=fp||strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))!=k.PublicKey){return ErrDenied}
	allowed:=false
	for _,op:=range settings.Operations{
		if operation!=""&&operation!=op{continue}
		req:=sftpRequest(p.FluxID,op)
		if !security.HasScope(k.Scopes,req.Scope){continue}
		decision,e:=evaluateClientPolicies(ctx,tx,client,req);if e!=nil{return e}
		if decision.Allowed{allowed=true;break}
	}
	if !allowed{return storage.ErrDenied}
	// A public-key probe does not record successful use. The post-proof
	// session/operation check receives no key and updates last-used metadata.
	if key==nil&&(k.LastUsedAt==nil||now.Unix()-*k.LastUsedAt>=60){
		if _,e=tx.ExecContext(ctx,"UPDATE client_ssh_keys SET last_used_at=? WHERE fingerprint=?",now.Unix(),fp);e!=nil{return e}
		if _,e=tx.ExecContext(ctx,"UPDATE client_identities SET last_used_at=? WHERE id=?",now.Unix(),client);e!=nil{return e}
	}
	return tx.Commit()
}
