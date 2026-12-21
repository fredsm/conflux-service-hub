package store

import (
 "context"
 "crypto/sha256"
 "database/sql"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "time"

 "github.com/fredsm/conflux-service-hub/internal/flux"
 "github.com/fredsm/conflux-service-hub/internal/security"
)

type ManagedDraft struct {
 Definition flux.Definition `json:"definition"`
 BaseRevision uint64 `json:"base_revision"`
 Token string `json:"token"`
}
func draftToken(base uint64,body []byte)string{
 h:=sha256.New();fmt.Fprintf(h,"%d\x00",base);h.Write(body);return hex.EncodeToString(h.Sum(nil))
}
func scanDraft(row interface{Scan(...any)error})(ManagedDraft,error){
 var d ManagedDraft;var b []byte
 e:=row.Scan(&d.BaseRevision,&b);if errors.Is(e,sql.ErrNoRows){return d,ErrNotFound};if e!=nil{return d,e}
 if e=json.Unmarshal(b,&d.Definition);e!=nil{return d,e}
 d.Token=draftToken(d.BaseRevision,b);return d,d.Definition.Validate()
}
func(s *Store) ManagedDraft(ctx context.Context,id string)(ManagedDraft,error){
 d,e:=scanDraft(s.db.QueryRowContext(ctx,"SELECT base_revision,definition FROM flux_drafts WHERE id=?",id));if e==nil&&d.Definition.ID!=id{return d,fmt.Errorf("invalid draft identity")};return d,e
}
func(s *Store) ListDrafts(ctx context.Context,after string,limit int)([]ManagedDraft,error){
 rows,e:=s.db.QueryContext(ctx,"SELECT base_revision,definition FROM flux_drafts WHERE id>? ORDER BY id LIMIT ?",after,boundedLimit(limit));if e!=nil{return nil,e};defer rows.Close()
 out:=[]ManagedDraft{};for rows.Next(){d,e:=scanDraft(rows);if e!=nil{return nil,e};out=append(out,d)};return out,rows.Err()
}
func(s *Store) SaveManagedDraft(ctx context.Context,a SessionActor,d flux.Definition,base uint64,expectedToken string,now time.Time)(ManagedDraft,error){
 if e:=d.Validate();e!=nil{return ManagedDraft{},e}
 if e:=flux.ValidateManagedSettings(d);e!=nil{return ManagedDraft{},e}
 if base>=1<<63-1{return ManagedDraft{},ErrConflict}
 b,e:=json.Marshal(d);if e!=nil{return ManagedDraft{},e}
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return ManagedDraft{},e};defer tx.Rollback()
 if _,e=requireActor(ctx,tx,a,security.FluxWrite,true,now);e!=nil{return ManagedDraft{},e}
 if e=checkUnownedFlux(ctx,tx,d.ID);e!=nil{return ManagedDraft{},e}
 var actual uint64
 e=tx.QueryRowContext(ctx,"SELECT revision FROM fluxes WHERE id=?",d.ID).Scan(&actual);if e!=nil&&!errors.Is(e,sql.ErrNoRows){return ManagedDraft{},e}
 if actual!=base{return ManagedDraft{},ErrConflict}
 old,e:=scanDraft(tx.QueryRowContext(ctx,"SELECT base_revision,definition FROM flux_drafts WHERE id=?",d.ID))
 if e==nil{if old.Token!=expectedToken{return ManagedDraft{},ErrConflict}}else if !errors.Is(e,ErrNotFound){return ManagedDraft{},e}else if expectedToken!=""{return ManagedDraft{},ErrConflict}
 if e=validateManagedDraftDependencies(ctx,tx,d,now);e!=nil{return ManagedDraft{},e}
 if _,e=tx.ExecContext(ctx,"INSERT INTO flux_drafts(id,base_revision,definition) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET base_revision=excluded.base_revision,definition=excluded.definition",d.ID,base,b);e!=nil{return ManagedDraft{},e}
 if e=audit(ctx,tx,now,"human",a.UserID,"flux.draft.save",d.ID,"success");e!=nil{return ManagedDraft{},e}
 return ManagedDraft{Definition:d,BaseRevision:base,Token:draftToken(base,b)},tx.Commit()
}
func(s *Store) DeleteManagedDraft(ctx context.Context,a SessionActor,id,token string,now time.Time)error{
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
 if _,e=requireActor(ctx,tx,a,security.FluxWrite,true,now);e!=nil{return e}
 old,e:=scanDraft(tx.QueryRowContext(ctx,"SELECT base_revision,definition FROM flux_drafts WHERE id=?",id));if e!=nil{return e}
 if old.Token!=token{return ErrConflict}
 if _,e=tx.ExecContext(ctx,"DELETE FROM flux_drafts WHERE id=?",id);e!=nil{return e}
 if e=audit(ctx,tx,now,"human",a.UserID,"flux.draft.delete",id,"success");e!=nil{return e};return tx.Commit()
}
func(s *Store) HistoryPage(ctx context.Context,id string,after uint64,limit int)([]FluxRecord,error){
 if after>=1<<63-1{return nil,ErrConflict}
 rows,e:=s.db.QueryContext(ctx,"SELECT revision,definition FROM flux_revisions WHERE flux_id=? AND revision>? ORDER BY revision LIMIT ?",id,after,boundedLimit(limit));if e!=nil{return nil,e};defer rows.Close()
 out:=[]FluxRecord{};for rows.Next(){var r FluxRecord;var b []byte;if e=rows.Scan(&r.Revision,&b);e!=nil{return nil,e};if e=json.Unmarshal(b,&r.Definition);e!=nil{return nil,e};if r.Definition.ID!=id{return nil,fmt.Errorf("invalid history identity")};if e=r.Definition.Validate();e!=nil{return nil,e};out=append(out,r)};return out,rows.Err()
}
// CheckFluxActor checks recent authorization before validation or runtime work;
// persistence checks it again transactionally with the actual mutation.
func(s *Store) CheckFluxActor(ctx context.Context,a SessionActor,now time.Time)error{
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
 if _,e=requireActor(ctx,tx,a,security.FluxWrite,true,now);e!=nil{return e};return tx.Commit()
}

func validateManagedDraftDependencies(ctx context.Context,tx *sql.Tx,d flux.Definition,now time.Time)error{
 var e error
 if _,e=validateNetworkDraft(ctx,tx,d);e!=nil{return e}
 d,e=validateDraftPlacement(ctx,tx,d);if e!=nil{return e}
 if e=validatePipelineBindings(ctx,tx,d);e!=nil{return e}
 if e=validateCryptoBindings(ctx,tx,d,now);e!=nil{return e}
 for _,ref:=range d.SecretRefs{if _,e=validateVaultReference(ctx,tx,d.ID,ref,now);e!=nil{return e}}
 if _,e:=flux.HTTPSettingsFor(d);e==nil{if _,e=validateHTTPDependencies(ctx,tx,d,now);e!=nil{return e}}
 if e=validateCDNDraft(ctx,tx,d,now);e!=nil{return e}
 if _,e=validateFileDraft(ctx,tx,d);e!=nil{return e}
 return nil
}

// Verify worker draft metadata without creating an instance or acquiring
// live dependencies. An embedded projection is never executable here.
func(s *Store) ValidateWorkerDraft(ctx context.Context,d flux.Definition,now time.Time)error{
 if !flux.IsWorkerRuntime(d.Runtime){return flux.ErrPlacement}
 metadata,e:=flux.DraftSettingsDefinition(d);if e!=nil{return e}
 switch {
 case flux.IsHTTPType(d.Type): _,e=flux.HTTPSettingsFor(metadata)
 case flux.IsDirectType(d.Type): _,e=flux.DirectSettingsFor(metadata)
 case d.Type==flux.CDNType: _,e=flux.CDNSettingsFor(metadata)
 default:return flux.ErrPlacement
 }
 if e!=nil{return e}
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
 if e=validateManagedDraftDependencies(ctx,tx,d,now);e!=nil{return e}
 return tx.Commit()
}
