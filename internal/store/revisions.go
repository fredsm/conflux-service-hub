package store

import (
	"context"
 "database/sql"
 "errors"
	"encoding/json"
	"fmt"
 "time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

// History starts at the revision present when schema 3 was installed.
func (s *Store) History(ctx context.Context,id string)([]FluxRecord,error){
	rows,err:=s.db.QueryContext(ctx,"SELECT revision,definition FROM flux_revisions WHERE flux_id=? ORDER BY revision",id)
	if err!=nil{return nil,err}
	defer rows.Close()
	out:=make([]FluxRecord,0)
	for rows.Next(){
		var rec FluxRecord
		var b []byte
		if err:=rows.Scan(&rec.Revision,&b);err!=nil{return nil,err}
		if err:=json.Unmarshal(b,&rec.Definition);err!=nil{return nil,err}
		if rec.Definition.ID!=id{return nil,fmt.Errorf("invalid revision identity")}
		if err:=rec.Definition.Validate();err!=nil{return nil,err}
		out=append(out,rec)
	}
	return out,rows.Err()
}

func (s *Store) Revision(ctx context.Context,id string,rev uint64)(FluxRecord,error){
	var rec FluxRecord
	var b []byte
	if err:=s.db.QueryRowContext(ctx,"SELECT definition FROM flux_revisions WHERE flux_id=? AND revision=?",id,rev).Scan(&b);err!=nil{if errors.Is(err,sql.ErrNoRows){return rec,ErrNotFound};return rec,err}
	if err:=json.Unmarshal(b,&rec.Definition);err!=nil{return rec,err}
	if rec.Definition.ID!=id{return rec,fmt.Errorf("invalid revision identity")}
	rec.Revision=rev
	return rec,rec.Definition.Validate()
}

// SaveDraft is intentionally separate from desired and running configuration.
// A draft records the base revision for optimistic activation.
func (s *Store) SaveDraft(ctx context.Context,d flux.Definition,base uint64)error{
	if err:=d.Validate();err!=nil{return err}
 if flux.IsWorkerRuntime(d.Runtime)||flux.IsNetworkType(d.Type){if err:=flux.ValidateManagedSettings(d);err!=nil{return err}}
	b,err:=json.Marshal(d)
	if err!=nil{return err}
	tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
 if err=checkUnownedFlux(ctx,tx,d.ID);err!=nil{return err}
 if flux.IsWorkerRuntime(d.Runtime)||flux.IsNetworkType(d.Type){
  if err=validateManagedDraftDependencies(ctx,tx,d,time.Now());err!=nil{return err}
 }else{
 d,err=validateDraftPlacement(ctx,tx,d);if err!=nil{return err}
 if err=validateCDNDraft(ctx,tx,d,time.Now());err!=nil{return err}
 if _,err=validateFileDraft(ctx,tx,d);err!=nil{return err}
 if err=validatePipelineBindings(ctx,tx,d);err!=nil{return err}
 if err=validateCryptoBindings(ctx,tx,d,time.Now());err!=nil{return err}
 for _,ref:=range d.SecretRefs{if _,err=validateVaultReference(ctx,tx,d.ID,ref,time.Now());err!=nil{return err}}
 }
 _,err=tx.ExecContext(ctx,"INSERT INTO flux_drafts(id,base_revision,definition) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET base_revision=excluded.base_revision,definition=excluded.definition",d.ID,base,b)
	if err!=nil{return err};return tx.Commit()
}

func (s *Store) Draft(ctx context.Context,id string)(FluxRecord,error){
	var rec FluxRecord
	var b []byte
	if err:=s.db.QueryRowContext(ctx,"SELECT base_revision,definition FROM flux_drafts WHERE id=?",id).Scan(&rec.Revision,&b);err!=nil{return rec,err}
	if err:=json.Unmarshal(b,&rec.Definition);err!=nil{return rec,err}
	if rec.Definition.ID!=id{return rec,fmt.Errorf("invalid draft identity")}
	return rec,rec.Definition.Validate()
}
