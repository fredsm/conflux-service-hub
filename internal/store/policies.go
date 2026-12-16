package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

type AccessPolicy struct{
	ID string `json:"id"`
	ClientID string `json:"client_id"`
	Enabled bool `json:"enabled"`
	Revision int64 `json:"revision"`
	UpdatedAt int64 `json:"updated_at"`
	security.PolicyDefinition
}
type PolicyChange struct{
	ClientID string `json:"client_id"`
	Enabled bool `json:"enabled"`
	ExpectedRevision int64 `json:"expected_revision"`
	security.PolicyDefinition
}
const policyColumns="id,client_id,enabled,revision,updated_at,definition"
func scanPolicy(row interface{Scan(...any)error})(AccessPolicy,error){
	var p AccessPolicy
	var raw []byte
	err:=row.Scan(&p.ID,&p.ClientID,&p.Enabled,&p.Revision,&p.UpdatedAt,&raw)
	if errors.Is(err,sql.ErrNoRows){return p,ErrNotFound}
	if err!=nil{return p,err}
	if json.Unmarshal(raw,&p.PolicyDefinition)!=nil||p.PolicyDefinition.Validate()!=nil{return p,ErrClientInvalid}
	return p,nil
}
func(s *Store) Policy(ctx context.Context,id string)(AccessPolicy,error){
	return scanPolicy(s.db.QueryRowContext(ctx,"SELECT "+policyColumns+" FROM access_policies WHERE id=? AND client_id IS NOT NULL",id))
}
func(s *Store) ListPolicies(ctx context.Context,after string,limit int)([]AccessPolicy,error){
	rows,err:=s.db.QueryContext(ctx,"SELECT "+policyColumns+" FROM access_policies WHERE client_id IS NOT NULL AND id>? ORDER BY id LIMIT ?",after,boundedLimit(limit));if err!=nil{return nil,err};defer rows.Close()
	out:=[]AccessPolicy{}
	for rows.Next(){p,e:=scanPolicy(rows);if e!=nil{return nil,e};out=append(out,p)}
	return out,rows.Err()
}
func(s *Store) PutPolicy(ctx context.Context,a SessionActor,id string,change PolicyChange,now time.Time)(AccessPolicy,error){
	if !security.ValidPolicyID(id)||!security.ValidPolicyID(change.ClientID)||change.ExpectedRevision<0||change.ExpectedRevision>=1<<63-1||change.PolicyDefinition.Validate()!=nil{return AccessPolicy{},ErrClientInvalid}
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return AccessPolicy{},err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.PolicyWrite,true,now);err!=nil{return AccessPolicy{},err}
	if _,err=clientByID(ctx,tx,change.ClientID);err!=nil{return AccessPolicy{},err}
	var revision int64
	var previous sql.NullString
	err=tx.QueryRowContext(ctx,"SELECT revision,client_id FROM access_policies WHERE id=?",id).Scan(&revision,&previous)
	if errors.Is(err,sql.ErrNoRows){revision=0}else if err!=nil{return AccessPolicy{},err}
	if revision!=change.ExpectedRevision{return AccessPolicy{},ErrClientConflict}
	// Bound policy evaluation even when administrators create many records.
	if !previous.Valid||previous.String!=change.ClientID{
		var count int
		if err=tx.QueryRowContext(ctx,"SELECT count(*) FROM access_policies WHERE client_id=?",change.ClientID).Scan(&count);err!=nil{return AccessPolicy{},err}
		if count>=64{return AccessPolicy{},ErrClientConflict}
	}
	raw,err:=json.Marshal(change.PolicyDefinition);if err!=nil{return AccessPolicy{},err}
	if revision==0{
		_,err=tx.ExecContext(ctx,"INSERT INTO access_policies(id,definition,revision,client_id,enabled,updated_at) VALUES (?,?,1,?,?,?)",id,raw,change.ClientID,change.Enabled,now.Unix())
	}else{
		_,err=tx.ExecContext(ctx,"UPDATE access_policies SET definition=?,revision=?,client_id=?,enabled=?,updated_at=? WHERE id=?",raw,revision+1,change.ClientID,change.Enabled,now.Unix(),id)
	}
	if err!=nil{return AccessPolicy{},err}
	if err=audit(ctx,tx,now,"human",a.UserID,"policy.put",id,"success");err!=nil{return AccessPolicy{},err}
	p:=AccessPolicy{ID:id,ClientID:change.ClientID,Enabled:change.Enabled,Revision:revision+1,UpdatedAt:now.Unix(),PolicyDefinition:change.PolicyDefinition}
	return p,tx.Commit()
}
func(s *Store) DeletePolicy(ctx context.Context,a SessionActor,id string,revision int64,now time.Time)error{
	if revision<1{return ErrClientInvalid}
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.PolicyWrite,true,now);err!=nil{return err}
	var current int64
	if err=tx.QueryRowContext(ctx,"SELECT revision FROM access_policies WHERE id=?",id).Scan(&current);errors.Is(err,sql.ErrNoRows){return ErrNotFound}else if err!=nil{return err}
	if revision!=current{return ErrClientConflict}
	if _,err=tx.ExecContext(ctx,"DELETE FROM access_policies WHERE id=?",id);err!=nil{return err}
	if err=audit(ctx,tx,now,"human",a.UserID,"policy.delete",id,"success");err!=nil{return err}
	return tx.Commit()
}
func evaluateClientPolicies(ctx context.Context,tx *sql.Tx,client string,request security.AccessRequest)(security.Decision,error){
	rows,err:=tx.QueryContext(ctx,"SELECT definition FROM access_policies WHERE client_id=? AND enabled=1 ORDER BY id",client);if err!=nil{return security.Decision{},err};defer rows.Close()
	policies:=[]security.PolicyDefinition{}
	for rows.Next(){
		var raw []byte;var p security.PolicyDefinition
		if err=rows.Scan(&raw);err!=nil{return security.Decision{},err}
		if len(policies)>=64||len(raw)>65536||json.Unmarshal(raw,&p)!=nil||p.Validate()!=nil{return security.Decision{Allowed:false,Reason:"invalid_policy"},nil}
		policies=append(policies,p)
	}
	if err=rows.Err();err!=nil{return security.Decision{},err}
	return security.Evaluate(policies,request),nil
}
type ClientSimulation struct{
	ClientID string `json:"client_id"`
	CredentialID string `json:"credential_id,omitempty"`
	security.AccessRequest
}
type SimulationResult struct{
	security.Decision
	CredentialChecked bool `json:"credential_checked"`
}
func(s *Store) SimulateClientPolicy(ctx context.Context,a SessionActor,input ClientSimulation,now time.Time)(SimulationResult,error){
	out:=SimulationResult{}
	if !input.AccessRequest.Valid()||!security.ValidPolicyID(input.ClientID){return out,ErrClientInvalid}
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return out,err};defer tx.Rollback()
	if _,err=requireActor(ctx,tx,a,security.PolicyWrite,false,now);err!=nil{return out,err}
	c,err:=clientByID(ctx,tx,input.ClientID);if err!=nil{return out,err}
	if !c.Enabled{out.Decision=security.Decision{Allowed:false,Reason:"client_disabled"};return out,nil}
	if input.CredentialID!=""{
		cred,err:=clientCredentialByID(ctx,tx,c.ID,input.CredentialID);if err!=nil{return out,err}
		out.CredentialChecked=true
		if cred.RevokedAt!=nil||cred.ExpiresAt<=now.Unix()||cred.CreatedAt>now.Unix(){out.Decision=security.Decision{Allowed:false,Reason:"credential_inactive"};return out,nil}
		if !security.HasScope(cred.Scopes,input.Scope){out.Decision=security.Decision{Allowed:false,Reason:"scope_denied"};return out,nil}
	}
	out.Decision,err=evaluateClientPolicies(ctx,tx,c.ID,input.AccessRequest)
	return out,err
}

// AuthorizeClientToken is the shared admission gate for machine requests.
// The caller supplies a trusted server-derived resource/action/method, never
// client-asserted identity or scope. Revocation and policy checks are live.
func(s *Store) AuthorizeClientToken(ctx context.Context,hash []byte,request security.AccessRequest,now time.Time)(security.Principal,security.Decision,error){
	var p security.Principal
	if len(hash)!=32||!request.Valid(){return p,security.Decision{Allowed:false,Reason:"invalid_request"},nil}
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return p,security.Decision{},err};defer tx.Rollback()
	p,decision,err:=authorizeClientTokenTx(ctx,tx,hash,request,now);if err!=nil{return security.Principal{},security.Decision{},err}
	if err=tx.Commit();err!=nil{return security.Principal{},security.Decision{},err}
	return p,decision,nil
}

func authorizeClientTokenTx(ctx context.Context,tx *sql.Tx,hash []byte,request security.AccessRequest,now time.Time)(security.Principal,security.Decision,error){
	var p security.Principal
	if len(hash)!=32||!request.Valid(){return p,security.Decision{Allowed:false,Reason:"invalid_request"},nil}
	cred,err:=scanClientCredential(tx.QueryRowContext(ctx,"SELECT "+credentialColumns+" FROM client_credentials WHERE token_hash=?",hash))
	if errors.Is(err,ErrNotFound){return p,security.Decision{Allowed:false,Reason:"invalid_credential"},nil};if err!=nil{return p,security.Decision{},err}
	c,err:=clientByID(ctx,tx,cred.ClientID);if err!=nil{return p,security.Decision{},err}
	if !c.Enabled||cred.RevokedAt!=nil||cred.ExpiresAt<=now.Unix()||cred.CreatedAt>now.Unix(){return p,security.Decision{Allowed:false,Reason:"invalid_credential"},nil}
	p=security.Principal{Kind:security.Client,ID:c.ID}
	decision:=security.Decision{Allowed:false,Reason:"scope_denied"}
	if security.HasScope(cred.Scopes,request.Scope){
		decision,err=evaluateClientPolicies(ctx,tx,c.ID,request);if err!=nil{return security.Principal{},security.Decision{},err}
	}
	if !decision.Allowed{
		if err=audit(ctx,tx,now,"client",c.ID,"client.access",cred.ID,"denied");err!=nil{return security.Principal{},security.Decision{},err}
	}else if cred.LastUsedAt==nil||now.Unix()-*cred.LastUsedAt>=60{
		if _,err=tx.ExecContext(ctx,"UPDATE client_credentials SET last_used_at=? WHERE id=?",now.Unix(),cred.ID);err!=nil{return security.Principal{},security.Decision{},err}
		if _,err=tx.ExecContext(ctx,"UPDATE client_identities SET last_used_at=? WHERE id=?",now.Unix(),c.ID);err!=nil{return security.Principal{},security.Decision{},err}
	}
	return p,decision,nil
}
