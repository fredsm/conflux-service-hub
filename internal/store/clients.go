package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

var (
	ErrClientConflict=errors.New("client or policy conflict")
	ErrClientInvalid=errors.New("invalid client configuration")
)

type ClientIdentity struct{
	ID string `json:"id"`
	Name string `json:"name"`
	Description string `json:"description"`
	Enabled bool `json:"enabled"`
	CreatedAt int64 `json:"created_at"`
	UpdatedAt int64 `json:"updated_at"`
	LastUsedAt *int64 `json:"last_used_at,omitempty"`
	PolicyIDs []string `json:"policy_ids"`
}
type ClientUpdate struct{
	Name *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	Enabled *bool `json:"enabled,omitempty"`
}
const clientColumns="id,name,description,enabled,created_at,updated_at,last_used_at,(SELECT json_group_array(policy_id) FROM (SELECT policy_id FROM client_policy_assignments WHERE client_id=client_identities.id ORDER BY policy_id))"
func scanClient(row interface{Scan(...any)error})(ClientIdentity,error){
	var c ClientIdentity
	var policies []byte
	err:=row.Scan(&c.ID,&c.Name,&c.Description,&c.Enabled,&c.CreatedAt,&c.UpdatedAt,&c.LastUsedAt,&policies)
	if err==nil{err=json.Unmarshal(policies,&c.PolicyIDs)}
	if errors.Is(err,sql.ErrNoRows){err=ErrNotFound}
	return c,err
}
func clientByID(ctx context.Context,q queryer,id string)(ClientIdentity,error){
	return scanClient(q.QueryRowContext(ctx,"SELECT "+clientColumns+" FROM client_identities WHERE id=?",id))
}
func(s *Store) Client(ctx context.Context,id string)(ClientIdentity,error){return clientByID(ctx,s.db,id)}
func(s *Store) ListClients(ctx context.Context,after string,limit int)([]ClientIdentity,error){
	rows,err:=s.db.QueryContext(ctx,"SELECT "+clientColumns+" FROM client_identities WHERE id>? ORDER BY id LIMIT ?",after,boundedLimit(limit));if err!=nil{return nil,err};defer rows.Close()
	out:=[]ClientIdentity{}
	for rows.Next(){c,e:=scanClient(rows);if e!=nil{return nil,e};out=append(out,c)}
	return out,rows.Err()
}
func validClientName(name string)bool{return strings.TrimSpace(name)!=""&&len(name)<=128}
func(s *Store) CreateClient(ctx context.Context,a SessionActor,id,name,description string,now time.Time)(ClientIdentity,error){
	if !security.ValidPolicyID(id)||!validClientName(name)||len(description)>1024{return ClientIdentity{},ErrClientInvalid}
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return ClientIdentity{},err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.ClientWrite,true,now);err!=nil{return ClientIdentity{},err}
	var exists int
	if err=tx.QueryRowContext(ctx,"SELECT EXISTS(SELECT 1 FROM client_identities WHERE id=?)",id).Scan(&exists);err!=nil{return ClientIdentity{},err}
	if exists==1{return ClientIdentity{},ErrClientConflict}
	// New identities are disabled until explicitly enabled by an administrator.
	if _,err=tx.ExecContext(ctx,"INSERT INTO client_identities(id,name,description,enabled,created_at,updated_at) VALUES (?,?,?,0,?,?)",id,name,description,now.Unix(),now.Unix());err!=nil{return ClientIdentity{},err}
	if err=audit(ctx,tx,now,"human",a.UserID,"client.create",id,"success");err!=nil{return ClientIdentity{},err}
	c,err:=clientByID(ctx,tx,id);if err!=nil{return c,err};return c,tx.Commit()
}
func(s *Store) UpdateClient(ctx context.Context,a SessionActor,id string,u ClientUpdate,now time.Time)(ClientIdentity,error){
	if u.Name==nil&&u.Description==nil&&u.Enabled==nil{return ClientIdentity{},ErrClientInvalid}
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return ClientIdentity{},err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.ClientWrite,true,now);err!=nil{return ClientIdentity{},err}
	c,err:=clientByID(ctx,tx,id);if err!=nil{return c,err}
	if u.Name!=nil{if !validClientName(*u.Name){return c,ErrClientInvalid};c.Name=*u.Name}
	if u.Description!=nil{if len(*u.Description)>1024{return c,ErrClientInvalid};c.Description=*u.Description}
	if u.Enabled!=nil{c.Enabled=*u.Enabled}
	if _,err=tx.ExecContext(ctx,"UPDATE client_identities SET name=?,description=?,enabled=?,updated_at=? WHERE id=?",c.Name,c.Description,c.Enabled,now.Unix(),id);err!=nil{return c,err}
	// A disabled identity cannot resurrect old credentials on re-enable.
	if !c.Enabled{
		if _,err=tx.ExecContext(ctx,"UPDATE client_credentials SET revoked_at=? WHERE client_id=? AND revoked_at IS NULL",now.Unix(),id);err!=nil{return c,err}
		if _,err=tx.ExecContext(ctx,"UPDATE client_certificates SET revoked_at=? WHERE client_id=? AND revoked_at IS NULL",now.Unix(),id);err!=nil{return c,err}
		if _,err=tx.ExecContext(ctx,"UPDATE client_ssh_keys SET revoked_at=? WHERE client_id=? AND revoked_at IS NULL",now.Unix(),id);err!=nil{return c,err}
	}
	if err=audit(ctx,tx,now,"human",a.UserID,"client.update",id,"success");err!=nil{return c,err}
	c.UpdatedAt=now.Unix()
	return c,tx.Commit()
}

type ClientCredential struct{
	ID string `json:"id"`
	ClientID string `json:"client_id"`
	Label string `json:"label"`
	CreatedAt int64 `json:"created_at"`
	ExpiresAt int64 `json:"expires_at"`
	RevokedAt *int64 `json:"revoked_at,omitempty"`
	LastUsedAt *int64 `json:"last_used_at,omitempty"`
}
type IssuedCredential struct{
	Credential ClientCredential `json:"credential"`
	Token string `json:"token"`
}
const credentialColumns="id,client_id,label,scopes,created_at,expires_at,revoked_at,last_used_at"
func scanClientCredential(row interface{Scan(...any)error})(ClientCredential,error){
	var c ClientCredential
	var raw []byte
	err:=row.Scan(&c.ID,&c.ClientID,&c.Label,&raw,&c.CreatedAt,&c.ExpiresAt,&c.RevokedAt,&c.LastUsedAt)
	if errors.Is(err,sql.ErrNoRows){return c,ErrNotFound}
	if err!=nil{return c,err}
	if string(raw)!="[]"&&c.RevokedAt==nil{c.RevokedAt=&c.CreatedAt}
	return c,nil
}
func clientCredentialByID(ctx context.Context,q queryer,client,id string)(ClientCredential,error){
	return scanClientCredential(q.QueryRowContext(ctx,"SELECT "+credentialColumns+" FROM client_credentials WHERE client_id=? AND id=?",client,id))
}
func(s *Store) ListClientCredentials(ctx context.Context,client,after string,limit int)([]ClientCredential,error){
	if _,err:=s.Client(ctx,client);err!=nil{return nil,err}
	rows,err:=s.db.QueryContext(ctx,"SELECT "+credentialColumns+" FROM client_credentials WHERE client_id=? AND id>? ORDER BY id LIMIT ?",client,after,boundedLimit(limit));if err!=nil{return nil,err};defer rows.Close()
	out:=[]ClientCredential{}
	for rows.Next(){c,e:=scanClientCredential(rows);if e!=nil{return nil,e};out=append(out,c)}
	return out,rows.Err()
}
const maxCredentialLifetime=365*24*time.Hour
func validCredential(label string,ttl time.Duration)bool{
	return validClientName(label)&&ttl>=time.Minute&&ttl<=maxCredentialLifetime
}
func issueCredential(ctx context.Context,tx *sql.Tx,client,label string,ttl time.Duration,now time.Time)(IssuedCredential,error){
	var out IssuedCredential
	if !validCredential(label,ttl){return out,ErrClientInvalid}
	var count int
	if err:=tx.QueryRowContext(ctx,"SELECT count(*) FROM client_credentials WHERE client_id=? AND revoked_at IS NULL AND expires_at>? AND scopes=X'5B5D'",client,now.Unix()).Scan(&count);err!=nil{return out,err}
	if count>=16{return out,ErrClientConflict}
	raw,err:=security.NewClientToken();if err!=nil{return out,err}
	id,err:=security.RandomToken();if err!=nil{return out,err}
	hash,_:=security.ClientTokenHash(raw)
	c:=ClientCredential{ID:id,ClientID:client,Label:label,CreatedAt:now.Unix(),ExpiresAt:now.Add(ttl).Unix()}
	if _,err=tx.ExecContext(ctx,"INSERT INTO client_credentials(id,client_id,token_hash,label,scopes,created_at,expires_at) VALUES (?,?,?,?,?,?,?)",id,client,hash,label,[]byte("[]"),c.CreatedAt,c.ExpiresAt);err!=nil{return out,err}
	return IssuedCredential{Credential:c,Token:raw},nil
}
func(s *Store) IssueClientCredential(ctx context.Context,a SessionActor,client,label string,ttl time.Duration,now time.Time)(IssuedCredential,error){
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return IssuedCredential{},err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.ClientWrite,true,now);err!=nil{return IssuedCredential{},err}
	c,err:=clientByID(ctx,tx,client);if err!=nil{return IssuedCredential{},err}
	if !c.Enabled{return IssuedCredential{},ErrClientConflict}
	out,err:=issueCredential(ctx,tx,client,label,ttl,now);if err!=nil{return IssuedCredential{},err}
	if err=audit(ctx,tx,now,"human",a.UserID,"client.credential.issue",out.Credential.ID,"success");err!=nil{return IssuedCredential{},err}
	if err=tx.Commit();err!=nil{return IssuedCredential{},err};return out,nil
}
func(s *Store) RotateClientCredential(ctx context.Context,a SessionActor,client,id string,ttl time.Duration,revokePrevious bool,now time.Time)(IssuedCredential,error){
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return IssuedCredential{},err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.ClientWrite,true,now);err!=nil{return IssuedCredential{},err}
	c,err:=clientByID(ctx,tx,client);if err!=nil{return IssuedCredential{},err}
	if !c.Enabled{return IssuedCredential{},ErrClientConflict}
	old,err:=clientCredentialByID(ctx,tx,client,id);if err!=nil{return IssuedCredential{},err}
	if old.RevokedAt!=nil||old.ExpiresAt<=now.Unix(){return IssuedCredential{},ErrClientConflict}
	if revokePrevious{
		if _,err=tx.ExecContext(ctx,"UPDATE client_credentials SET revoked_at=? WHERE id=?",now.Unix(),id);err!=nil{return IssuedCredential{},err}
	}
	out,err:=issueCredential(ctx,tx,client,old.Label,ttl,now);if err!=nil{return IssuedCredential{},err}
	if err=audit(ctx,tx,now,"human",a.UserID,"client.credential.rotate",out.Credential.ID,"success");err!=nil{return IssuedCredential{},err}
	if revokePrevious{if err=audit(ctx,tx,now,"human",a.UserID,"client.credential.revoke",id,"success");err!=nil{return IssuedCredential{},err}}
	if err=tx.Commit();err!=nil{return IssuedCredential{},err};return out,nil
}
func(s *Store) RevokeClientCredential(ctx context.Context,a SessionActor,client,id string,now time.Time)error{
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.ClientWrite,true,now);err!=nil{return err}
	if _,err=clientCredentialByID(ctx,tx,client,id);err!=nil{return err}
	if _,err=tx.ExecContext(ctx,"UPDATE client_credentials SET revoked_at=COALESCE(revoked_at,?) WHERE id=? AND client_id=?",now.Unix(),id,client);err!=nil{return err}
	if err=audit(ctx,tx,now,"human",a.UserID,"client.credential.revoke",id,"success");err!=nil{return err}
	return tx.Commit()
}
