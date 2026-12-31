package store

import (
 "context"
 "database/sql"
 "encoding/json"
 "errors"
 "fmt"
 "time"
 "slices"

 "github.com/fredsm/conflux-service-hub/internal/flux"
 "github.com/fredsm/conflux-service-hub/internal/security"
 "github.com/fredsm/conflux-service-hub/internal/vault"
)

var ErrVaultConflict=errors.New("vault revision conflict or referenced record")
var ErrVaultInvalid=errors.New("invalid vault configuration")

type Vault struct { s *Store; keys *vault.Keyring }
type VaultStatus struct { ActiveKeyVersion int64 `json:"active_key_version"`; KeyVersions int `json:"key_versions"` }
type VaultRecord struct {
 ID string `json:"id"`
 Type string `json:"type"`
 Name string `json:"name"`
 Description string `json:"description"`
 Tags []string `json:"tags"`
 Enabled bool `json:"enabled"`
 ExpiresAt *int64 `json:"expires_at"`
 Version int64 `json:"version"`
 Revision int64 `json:"revision"`
 CreatedAt int64 `json:"created_at"`
 UpdatedAt int64 `json:"updated_at"`
}
type VaultCreate struct {
 ID string `json:"id"`
 Type string `json:"type"`
 Name string `json:"name"`
 Description string `json:"description"`
 Tags []string `json:"tags"`
 ExpiresAt *int64 `json:"expires_at"`
 Value json.RawMessage `json:"value"`
}
type VaultUpdate struct {
 Name *string `json:"name"`
 Description *string `json:"description"`
 Tags *[]string `json:"tags"`
 Enabled *bool `json:"enabled"`
 ExpiresAt *int64 `json:"expires_at"` // zero clears expiration
 ExpectedRevision int64 `json:"expected_revision"`
}
type VaultVersion struct { Version int64 `json:"version"`; KeyVersion int64 `json:"key_version"`; CreatedAt int64 `json:"created_at"` }

func OpenVault(ctx context.Context,s *Store,keys *vault.Keyring,now time.Time)(*Vault,error){
 v:=&Vault{s,keys}
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return nil,e};defer tx.Rollback()
 var n int
 if e=tx.QueryRowContext(ctx,"SELECT (SELECT count(*) FROM vault_keys)+(SELECT count(*) FROM vault_state)+(SELECT count(*) FROM vault_entries)+(SELECT count(*) FROM vault_records)+(SELECT count(*) FROM vault_grants)").Scan(&n);e!=nil{return nil,e}
 if n==0{
  key,e:=keys.Provision(1);if e!=nil{return nil,e};defer clear(key)
  if _,e=tx.ExecContext(ctx,"INSERT INTO vault_keys VALUES(1,?,?)",vault.Fingerprint(key),now.Unix());e!=nil{return nil,e}
  if _,e=tx.ExecContext(ctx,"INSERT INTO vault_state VALUES(1,1)");e!=nil{return nil,e}
  if e=audit(ctx,tx,now,"internal","local","vault.key.initialize","1","success");e!=nil{return nil,e}
 }
 if _,e=v.check(ctx,tx);e!=nil{return nil,e}
 if e=tx.Commit();e!=nil{return nil,e};return v,nil
}
func(v *Vault) check(ctx context.Context,tx *sql.Tx)(VaultStatus,error){
 var st VaultStatus
 if e:=tx.QueryRowContext(ctx,"SELECT active_version FROM vault_state WHERE id=1").Scan(&st.ActiveKeyVersion);e!=nil{return st,vault.ErrKey}
 rows,e:=tx.QueryContext(ctx,"SELECT version,fingerprint FROM vault_keys ORDER BY version");if e!=nil{return st,e};defer rows.Close()
 var last int64
 for rows.Next(){var ver int64;var fp []byte;if e=rows.Scan(&ver,&fp);e!=nil{return st,e};if ver!=last+1{return st,vault.ErrKey};key,e:=v.keys.Load(ver,fp);if e!=nil{return st,e};clear(key);last=ver;st.KeyVersions++}
 if e=rows.Err();e!=nil{return st,e};if e=rows.Close();e!=nil{return st,e}
 if last!=st.ActiveKeyVersion||last<1{return st,vault.ErrKey}
 var bad int
 e=tx.QueryRowContext(ctx,`SELECT
 (SELECT count(*) FROM vault_records r LEFT JOIN vault_keys k ON r.key_version=k.version LEFT JOIN vault_entries v ON r.id=v.id WHERE k.version IS NULL OR v.id IS NULL OR r.version>v.version)
 +(SELECT count(*) FROM vault_entries v WHERE NOT EXISTS(SELECT 1 FROM vault_records r WHERE r.id=v.id AND r.version=v.version))`).Scan(&bad)
 if e!=nil{return st,e};if bad!=0{return st,vault.ErrCiphertext};return st,nil
}
func(v *Vault) Status(ctx context.Context)(VaultStatus,error){
 tx,e:=v.s.db.BeginTx(ctx,nil);if e!=nil{return VaultStatus{},e};defer tx.Rollback()
 st,e:=v.check(ctx,tx);if e!=nil{return st,e};return st,tx.Commit()
}
// RotateKey is a local operator operation; historical keys remain necessary.
func(v *Vault) RotateKey(ctx context.Context,now time.Time)(int64,error){
 tx,e:=v.s.db.BeginTx(ctx,nil);if e!=nil{return 0,e};defer tx.Rollback()
 st,e:=v.check(ctx,tx);if e!=nil{return 0,e};if st.KeyVersions>=1024{return 0,ErrVaultConflict}
 next:=st.ActiveKeyVersion+1
 key,e:=v.keys.Provision(next);if e!=nil{return 0,e};defer clear(key)
 if _,e=tx.ExecContext(ctx,"INSERT INTO vault_keys VALUES(?,?,?)",next,vault.Fingerprint(key),now.Unix());e!=nil{return 0,e}
 if _,e=tx.ExecContext(ctx,"UPDATE vault_state SET active_version=? WHERE id=1",next);e!=nil{return 0,e}
 if e=audit(ctx,tx,now,"internal","local","vault.key.rotate",fmt.Sprint(next),"success");e!=nil{return 0,e}
 return next,tx.Commit()
}
const vaultSelect="SELECT id,kind,name,description,tags,enabled,expires_at,version,revision,created_at,updated_at FROM vault_entries"
func scanVault(row interface{Scan(...any)error})(VaultRecord,error){
 var r VaultRecord;var tags []byte
 e:=row.Scan(&r.ID,&r.Type,&r.Name,&r.Description,&tags,&r.Enabled,&r.ExpiresAt,&r.Version,&r.Revision,&r.CreatedAt,&r.UpdatedAt)
 if errors.Is(e,sql.ErrNoRows){return r,ErrNotFound};if e!=nil{return r,e}
 e=json.Unmarshal(tags,&r.Tags);return r,e
}
func getVault(ctx context.Context,q queryer,id string)(VaultRecord,error){return scanVault(q.QueryRowContext(ctx,vaultSelect+" WHERE id=?",id))}
func restrictedVaultKind(kind string)bool{return kind=="ca-keypair"||kind=="csr-request"||kind=="issued-public"}
func(v *Vault) Get(ctx context.Context,id string)(VaultRecord,error){r,e:=getVault(ctx,v.s.db,id);if e==nil&&restrictedVaultKind(r.Type){return VaultRecord{},ErrNotFound};return r,e}
func(v *Vault) List(ctx context.Context,after string,limit int)([]VaultRecord,error){
 rows,e:=v.s.db.QueryContext(ctx,vaultSelect+" WHERE kind NOT IN ('ca-keypair','csr-request','issued-public') AND id>? ORDER BY id LIMIT ?",after,boundedLimit(limit));if e!=nil{return nil,e};defer rows.Close()
 out:=[]VaultRecord{};for rows.Next(){r,e:=scanVault(rows);if e!=nil{return nil,e};out=append(out,r)};return out,rows.Err()
}
func validMetadata(r VaultRecord,now time.Time)bool{
 if !vault.ValidID(r.ID)||!vault.ValidType(r.Type)||len(r.Name)==0||len(r.Name)>128||len(r.Description)>1024||len(r.Tags)>32{return false}
 for _,tag:=range r.Tags{if len(tag)==0||len(tag)>64{return false}}
 return r.ExpiresAt==nil||*r.ExpiresAt>0
}
func(v *Vault) writeVersion(ctx context.Context,tx *sql.Tx,r VaultRecord,value []byte,now time.Time)error{
 var ver int64;var fp []byte
 if e:=tx.QueryRowContext(ctx,"SELECT k.version,k.fingerprint FROM vault_state s JOIN vault_keys k ON k.version=s.active_version WHERE s.id=1").Scan(&ver,&fp);e!=nil{return vault.ErrKey}
 key,e:=v.keys.Load(ver,fp);if e!=nil{return e};defer clear(key)
 nonce,ct,e:=vault.Seal(key,r.ID,r.Type,r.Version,ver,value);if e!=nil{return e}
 _,e=tx.ExecContext(ctx,"INSERT INTO vault_records(id,version,key_version,nonce,ciphertext,created_at) VALUES(?,?,?,?,?,?)",r.ID,r.Version,ver,nonce,ct,now.Unix());return e
}
func(v *Vault) Create(ctx context.Context,a SessionActor,c VaultCreate,now time.Time)(VaultRecord,error){
 if restrictedVaultKind(c.Type){return VaultRecord{},ErrVaultInvalid}
 return v.createVaultRecord(ctx,a,c,"vault.create",now)
}
// createVaultRecord uses the same authorization and atomic encryption boundary
// for each typed manager; action is chosen by internal code, never by clients.
func(v *Vault) createVaultRecord(ctx context.Context,a SessionActor,c VaultCreate,action string,now time.Time)(VaultRecord,error){
 tx,e:=v.s.db.BeginTx(ctx,nil);if e!=nil{return VaultRecord{},e};defer tx.Rollback()
 permission:=security.VaultWrite
 if c.Type=="ca-keypair"{permission=security.CAWrite}
 if _,e=requireActor(ctx,tx,a,permission,true,now);e!=nil{return VaultRecord{},e}
 r,e:=v.insertVaultRecord(ctx,tx,a,c,action,now);if e!=nil{return r,e}
 return r,tx.Commit()
}
// insertVaultRecord is transaction-local; callers must authorize the exact
// operation before invoking it. Issuance uses this to commit key + ledger together.
func(v *Vault) insertVaultRecord(ctx context.Context,tx *sql.Tx,a SessionActor,c VaultCreate,action string,now time.Time)(VaultRecord,error){
 r:=VaultRecord{ID:c.ID,Type:c.Type,Name:c.Name,Description:c.Description,Tags:c.Tags,Enabled:true,ExpiresAt:c.ExpiresAt,Version:1,Revision:1,CreatedAt:now.Unix(),UpdatedAt:now.Unix()}
 if r.Tags==nil{r.Tags=[]string{}}
 if !validMetadata(r,now)||vault.ValidateValue(c.Type,c.Value)!=nil||r.ExpiresAt!=nil&&*r.ExpiresAt<=now.Unix(){return r,ErrVaultInvalid}
 if _,e:=getVault(ctx,tx,c.ID);e==nil{return r,ErrVaultConflict}else if !errors.Is(e,ErrNotFound){return r,e}
 tags,_:=json.Marshal(r.Tags)
 if _,e:=tx.ExecContext(ctx,"INSERT INTO vault_entries VALUES(?,?,?,?,?,?,?,?,?,?,?)",r.ID,r.Type,r.Name,r.Description,tags,r.Enabled,r.ExpiresAt,r.Version,r.Revision,r.CreatedAt,r.UpdatedAt);e!=nil{return r,e}
 if e:=v.writeVersion(ctx,tx,r,c.Value,now);e!=nil{return r,e}
 if e:=audit(ctx,tx,now,"human",a.UserID,action,r.ID,"success");e!=nil{return r,e};return r,nil
}

func(v *Vault) Update(ctx context.Context,a SessionActor,id string,c VaultUpdate,now time.Time)(VaultRecord,error){
 tx,e:=v.s.db.BeginTx(ctx,nil);if e!=nil{return VaultRecord{},e};defer tx.Rollback()
 if _,e=requireActor(ctx,tx,a,security.VaultWrite,true,now);e!=nil{return VaultRecord{},e}
 r,e:=getVault(ctx,tx,id);if e!=nil{return r,e};if restrictedVaultKind(r.Type){return VaultRecord{},ErrNotFound};if c.ExpectedRevision!=r.Revision{return r,ErrVaultConflict}
 if c.Name!=nil{r.Name=*c.Name};if c.Description!=nil{r.Description=*c.Description};if c.Tags!=nil{r.Tags=*c.Tags};if c.Enabled!=nil{r.Enabled=*c.Enabled}
 if c.ExpiresAt!=nil{if *c.ExpiresAt==0{r.ExpiresAt=nil}else if *c.ExpiresAt<=now.Unix(){return r,ErrVaultInvalid}else{r.ExpiresAt=c.ExpiresAt}}
 if !validMetadata(r,now){return r,ErrVaultInvalid};if r.Tags==nil{r.Tags=[]string{}}
 r.Revision++;r.UpdatedAt=now.Unix();tags,_:=json.Marshal(r.Tags)
 if _,e=tx.ExecContext(ctx,"UPDATE vault_entries SET name=?,description=?,tags=?,enabled=?,expires_at=?,revision=?,updated_at=? WHERE id=?",r.Name,r.Description,tags,r.Enabled,r.ExpiresAt,r.Revision,r.UpdatedAt,id);e!=nil{return r,e}
 if e=audit(ctx,tx,now,"human",a.UserID,"vault.update",id,"success");e!=nil{return r,e};return r,tx.Commit()
}
func(v *Vault) Rotate(ctx context.Context,a SessionActor,id string,expected int64,value []byte,now time.Time)(VaultRecord,error){
 tx,e:=v.s.db.BeginTx(ctx,nil);if e!=nil{return VaultRecord{},e};defer tx.Rollback()
 if _,e=requireActor(ctx,tx,a,security.VaultWrite,true,now);e!=nil{return VaultRecord{},e}
 r,e:=getVault(ctx,tx,id);if e!=nil{return r,e};if restrictedVaultKind(r.Type){return VaultRecord{},ErrNotFound};if expected!=r.Revision{return r,ErrVaultConflict}
 if issued,e:=hasIssuance(ctx,tx,id);e!=nil{return r,e}else if issued{return r,ErrVaultConflict}
 if vault.ValidateValue(r.Type,value)!=nil{return r,ErrVaultInvalid}
 r.Version++;r.Revision++;r.UpdatedAt=now.Unix()
 if e=v.writeVersion(ctx,tx,r,value,now);e!=nil{return r,e}
 if _,e=tx.ExecContext(ctx,"UPDATE vault_entries SET version=?,revision=?,updated_at=? WHERE id=?",r.Version,r.Revision,r.UpdatedAt,id);e!=nil{return r,e}
 if e=audit(ctx,tx,now,"human",a.UserID,"vault.rotate",id,"success");e!=nil{return r,e};return r,tx.Commit()
}
func(v *Vault) Versions(ctx context.Context,id string,after int64,limit int)([]VaultVersion,error){
 if _,e:=v.Get(ctx,id);e!=nil{return nil,e}
 rows,e:=v.s.db.QueryContext(ctx,"SELECT version,key_version,created_at FROM vault_records WHERE id=? AND version>? ORDER BY version LIMIT ?",id,after,boundedLimit(limit));if e!=nil{return nil,e};defer rows.Close()
 out:=[]VaultVersion{};for rows.Next(){var r VaultVersion;if e=rows.Scan(&r.Version,&r.KeyVersion,&r.CreatedAt);e!=nil{return nil,e};out=append(out,r)};return out,rows.Err()
}
func(v *Vault) Grants(ctx context.Context,id string,after string,limit int)([]string,error){
 if _,e:=v.Get(ctx,id);e!=nil{return nil,e}
 rows,e:=v.s.db.QueryContext(ctx,"SELECT flux_id FROM vault_grants WHERE record_id=? AND flux_id>? ORDER BY flux_id LIMIT ?",id,after,boundedLimit(limit));if e!=nil{return nil,e};defer rows.Close()
 out:=[]string{};for rows.Next(){var f string;if e=rows.Scan(&f);e!=nil{return nil,e};out=append(out,f)};return out,rows.Err()
}
func(v *Vault) SetGrant(ctx context.Context,a SessionActor,id,fluxID string,allow bool,now time.Time)error{
 if !vault.ValidID(fluxID){return ErrVaultInvalid}
 tx,e:=v.s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
 if _,e=requireActor(ctx,tx,a,security.VaultWrite,true,now);e!=nil{return e}
 r,e:=getVault(ctx,tx,id);if e!=nil{return e}
 if restrictedVaultKind(r.Type){return ErrNotFound};if allow&&r.Type=="tls-keypair"{return ErrVaultInvalid}
 action:="vault.grant.revoke"
 if allow{action="vault.grant.add";_,e=tx.ExecContext(ctx,"INSERT INTO vault_grants VALUES(?,?,?) ON CONFLICT DO NOTHING",id,fluxID,now.Unix())}else{_,e=tx.ExecContext(ctx,"DELETE FROM vault_grants WHERE record_id=? AND flux_id=?",id,fluxID)}
 if e!=nil{return e}
 if !allow{if _,e=tx.ExecContext(ctx,"DELETE FROM payload_crypto_grants WHERE record_id=? AND flux_id=?",id,fluxID);e!=nil{return e}}
 if e=audit(ctx,tx,now,"human",a.UserID,action,id+"/"+fluxID,"success");e!=nil{return e};return tx.Commit()
}
func(v *Vault) Delete(ctx context.Context,a SessionActor,id string,expected int64,now time.Time)error{
 tx,e:=v.s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
 if _,e=requireActor(ctx,tx,a,security.VaultWrite,true,now);e!=nil{return e}
 r,e:=getVault(ctx,tx,id);if e!=nil{return e};if restrictedVaultKind(r.Type){return ErrNotFound};if expected!=r.Revision||r.Enabled{return ErrVaultConflict}
 if issued,e:=hasIssuance(ctx,tx,id);e!=nil{return e}else if issued{return ErrVaultConflict}
 referenced,e:=connectivityVaultReferenced(ctx,tx,id);if e!=nil{return e};if referenced{return ErrVaultConflict}
 var n int
 if e=tx.QueryRowContext(ctx,"SELECT (SELECT count(*) FROM vault_grants WHERE record_id=?)+(SELECT count(*) FROM software_vault_grants WHERE record_id=?)+(SELECT count(*) FROM software_registry_revisions WHERE credential_id=?)+(SELECT count(*) FROM software_definition_revisions WHERE key_id=?)+(SELECT count(*) FROM git_repository_revisions WHERE credential_id=?)+(SELECT count(*) FROM git_credential_grants WHERE record_id=?)",id,id,id,id,id,id).Scan(&n);e!=nil{return e};if n!=0{return ErrVaultConflict}
 if e=tx.QueryRowContext(ctx,`SELECT count(*) FROM (SELECT definition FROM pipeline_drafts UNION ALL SELECT definition FROM pipeline_revisions),json_each(CAST(definition AS TEXT),'$.steps') WHERE json_extract(json_each.value,'$.crypto.key_ref')=?`,"vault://"+id).Scan(&n);e!=nil{return e};if n!=0{return ErrVaultConflict}
 rows,e:=tx.QueryContext(ctx,"SELECT definition FROM fluxes UNION ALL SELECT definition FROM flux_drafts UNION ALL SELECT definition FROM flux_revisions");if e!=nil{return e};defer rows.Close()
 for rows.Next(){var b []byte;var d flux.Definition;if e=rows.Scan(&b);e!=nil{return e};if e=json.Unmarshal(b,&d);e!=nil{return e};if slices.Contains(d.SecretRefs,"vault://"+id){return ErrVaultConflict}}
 if e=rows.Err();e!=nil{return e};if e=rows.Close();e!=nil{return e}
 if _,e=tx.ExecContext(ctx,"DELETE FROM vault_records WHERE id=?",id);e!=nil{return e}
 if _,e=tx.ExecContext(ctx,"DELETE FROM vault_entries WHERE id=?",id);e!=nil{return e}
 if e=audit(ctx,tx,now,"human",a.UserID,"vault.delete",id,"success");e!=nil{return e};return tx.Commit()
}
func validateVaultReference(ctx context.Context,q queryer,fluxID,ref string,now time.Time)(VaultRecord,error){
 id,ok:=vault.ReferenceID(ref);if !ok||!vault.ValidID(fluxID){return VaultRecord{},ErrVaultInvalid}
 r,e:=getVault(ctx,q,id);if e!=nil{return r,e}
 if !r.Enabled||restrictedVaultKind(r.Type)||r.Type=="tls-keypair"||r.ExpiresAt!=nil&&*r.ExpiresAt<=now.Unix(){return r,ErrDenied}
 var n int
 if e=q.QueryRowContext(ctx,"SELECT count(*) FROM vault_grants WHERE record_id=? AND flux_id=?",id,fluxID).Scan(&n);e!=nil{return r,e}
 if n!=1{return r,ErrDenied};return r,nil
}
func(s *Store) ValidateVaultReference(ctx context.Context,fluxID,ref string,now time.Time)error{
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
 if _,e=validateVaultReference(ctx,tx,fluxID,ref,now);e!=nil{return e};return tx.Commit()
}
// Resolve accepts only trusted in-process Flux principals, never HTTP input.
// The caller owns the returned JSON bytes and must clear them after use.
func(v *Vault) Resolve(ctx context.Context,p security.Principal,ref string,now time.Time)([]byte,error){
 if p.Kind!=security.Flux||!vault.ValidID(p.ID){return nil,ErrDenied}
 tx,e:=v.s.db.BeginTx(ctx,nil);if e!=nil{return nil,e};defer tx.Rollback()
 r,e:=validateVaultReference(ctx,tx,p.ID,ref,now);if e!=nil{return nil,e}
 if vault.IsPayloadKeyType(r.Type)||r.Type=="ssh-host-key"{return nil,ErrDenied}
 var body []byte;var d flux.Definition
 if e=tx.QueryRowContext(ctx,"SELECT definition FROM fluxes WHERE id=?",p.ID).Scan(&body);e!=nil{return nil,ErrDenied}
 if json.Unmarshal(body,&d)!=nil||d.ID!=p.ID||!d.Enabled||!slices.Contains(d.SecretRefs,ref){return nil,ErrDenied}
 var kv int64;var nonce,ct,fp []byte
 if e=tx.QueryRowContext(ctx,"SELECT r.key_version,r.nonce,r.ciphertext,k.fingerprint FROM vault_records r JOIN vault_keys k ON k.version=r.key_version WHERE r.id=? AND r.version=?",r.ID,r.Version).Scan(&kv,&nonce,&ct,&fp);e!=nil{return nil,vault.ErrKey}
 key,e:=v.keys.Load(kv,fp);if e!=nil{return nil,e};defer clear(key)
 value,e:=vault.Open(key,r.ID,r.Type,r.Version,kv,nonce,ct);if e!=nil{return nil,e}
 if e=audit(ctx,tx,now,"flux",p.ID,"vault.resolve",r.ID,"success");e!=nil{clear(value);return nil,e}
 if e=tx.Commit();e!=nil{clear(value);return nil,e};return value,nil
}
