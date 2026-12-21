package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

var ErrConflict = errors.New("Flux revision conflict")

type FluxRecord struct {
	Definition flux.Definition `json:"definition"`
	Revision   uint64          `json:"revision"`
}

// SaveFlux uses optimistic concurrency. expected=0 creates a new Flux.
// Desired state is durable; observed runtime state is not stored here.
func (s *Store) SaveFlux(ctx context.Context, d flux.Definition, expected uint64) (FluxRecord, error) {
	return s.saveFlux(ctx, d, expected, nil, time.Now(), false)
}

func (s *Store) SaveFluxAuthorized(ctx context.Context, a SessionActor, d flux.Definition, expected uint64, now time.Time) (FluxRecord, error) {
	return s.saveFlux(ctx, d, expected, &a, now, false)
}

// StopFluxAuthorized permits the exact disable transition, including a
// deployment-owned Flux, without transferring its ownership.
func(s *Store) StopFluxAuthorized(ctx context.Context,a SessionActor,d flux.Definition,expected uint64,now time.Time)(FluxRecord,error){
 return s.saveFlux(ctx,d,expected,&a,now,true)
}

func (s *Store) saveFlux(ctx context.Context, d flux.Definition, expected uint64, a *SessionActor, now time.Time, stop bool) (FluxRecord, error) {
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return FluxRecord{},err};defer tx.Rollback()
 if a!=nil{if _,err=requireActor(ctx,tx,*a,security.FluxWrite,true,now);err!=nil{return FluxRecord{},err}}
 if err=checkUnownedFlux(ctx,tx,d.ID);err!=nil{
  if !stop||!errors.Is(err,ErrConflict)||d.Enabled{return FluxRecord{},err}
  // Disabling a managed Flux is a safety operation, never a general edit.
  var old flux.Definition;var raw []byte;var revision uint64
  if err=tx.QueryRowContext(ctx,"SELECT revision,definition FROM fluxes WHERE id=?",d.ID).Scan(&revision,&raw);err!=nil{return FluxRecord{},err}
  if json.Unmarshal(raw,&old)!=nil||revision!=expected{return FluxRecord{},ErrConflict}
  old.Enabled=false
  want,e:=json.Marshal(old);if e!=nil{return FluxRecord{},e}
  actual,e:=json.Marshal(d);if e!=nil{return FluxRecord{},e}
  if string(want)!=string(actual){return FluxRecord{},ErrConflict}
 }
 rec,err:=s.saveFluxTx(ctx,tx,d,expected,now);if err!=nil{return rec,err}
 if a!=nil{if err=audit(ctx,tx,now,"human",a.UserID,"flux.apply",d.ID,"success");err!=nil{return FluxRecord{},err}}
 if err=tx.Commit();err!=nil{return FluxRecord{},err}
 return rec,nil
}

// saveFluxTx is the single desired-state write path, also used for the
// all-or-nothing create-only Blueprint deployment transaction.
func(s *Store) saveFluxTx(ctx context.Context,tx *sql.Tx,d flux.Definition,expected uint64,now time.Time)(FluxRecord,error){
	if err := d.Validate(); err != nil {
		return FluxRecord{}, err
	}
	// Each network capability is independently opt-in.
 if d.Enabled&&(d.Type==flux.TCPProxyType&&s.tcpDeployment.Load()==nil||d.Type==flux.UDPProxyType&&s.udpDeployment.Load()==nil||d.Type==flux.HTTPForwardProxyType&&s.forwardDeployment.Load()==nil){return FluxRecord{},flux.ErrNetworkUnavailable}
 if flux.IsNetworkType(d.Type) {if _,e:=flux.NetworkSettingsFor(d);e!=nil{return FluxRecord{},e}}
 // Non-embedded desired state is allowed only for the explicit staged worker capability.
 if d.Runtime != flux.Embedded && (!s.workerExecution.Load()||!flux.IsWorkerRuntime(d.Runtime)){return FluxRecord{},flux.ErrPlacement}
 if expected >= 1<<63-1 {
		return FluxRecord{}, ErrConflict
	}
	body, err := json.Marshal(d)
	if err != nil {
		return FluxRecord{}, err
	}
	if d.Runtime!=flux.Embedded{if e:=validateWorkerExecutionTx(ctx,tx,d,true);e!=nil{return FluxRecord{},e}}
 if flux.IsNetworkType(d.Type)&&d.Enabled{
  if _,e:=validateNetworkDraft(ctx,tx,d);e!=nil{return FluxRecord{},e}
  cfg,_:=flux.NetworkSettingsFor(d)
  r,e:=getConnectivity(ctx,tx,cfg.ListenerID);if e!=nil{return FluxRecord{},e}
  if d.Type==flux.TCPProxyType&&!s.TCPListenerApproved(*r.Definition.Listener)||d.Type==flux.UDPProxyType&&!s.UDPListenerApproved(*r.Definition.Listener)||d.Type==flux.HTTPForwardProxyType&&!s.ForwardListenerApproved(*r.Definition.Listener){return FluxRecord{},flux.ErrNetworkUnavailable}
 }
 // Only a trusted runtime owner can enable the HTTPS implementation.
	if flux.IsFileServiceType(d.Type) && d.Enabled {
		if !(d.Type==flux.FileServiceType&&s.httpsFiles.Load()||d.Type==flux.SFTPType&&s.sftpFiles.Load()||d.Type==flux.WebDAVType&&s.davFiles.Load()){return FluxRecord{},flux.ErrFileSettings}
		if _,e:=flux.FileSettingsFor(d);e!=nil{return FluxRecord{},e}
	}
	if _, err := validateFileDraft(ctx, tx, d); err != nil { return FluxRecord{}, err }
	if err := validateCDNDraft(ctx, tx, d, now); err != nil {
		settings, typed := flux.CDNSettingsFor(d)
		if d.Enabled || typed != nil || !settings.DeliveryEnabled() {
			return FluxRecord{}, err
		}
	}
	// Disabled typed HTTP definitions cannot resolve credentials. Allow
	// disabling even after revocation; enabling always validates live grants.
	if _, typed := flux.HTTPSettingsFor(d); d.Enabled || typed != nil && !flux.IsDirectType(d.Type) && d.Type != flux.CDNType {
		for _, ref := range d.SecretRefs {
			if _, err := validateVaultReference(ctx, tx, d.ID, ref, now); err != nil {
				return FluxRecord{}, err
			}
		}
	}
	if err := validatePipelineBindings(ctx, tx, d); err != nil {
		return FluxRecord{}, err
	}
	if d.Enabled {
		if err := validateCryptoBindings(ctx, tx, d, now); err != nil {
			return FluxRecord{}, err
		}
	}
	var actual uint64
	err = tx.QueryRowContext(ctx, "SELECT revision FROM fluxes WHERE id=?", d.ID).Scan(&actual)
	if errors.Is(err, sql.ErrNoRows) {
		if expected != 0 {
			return FluxRecord{}, ErrConflict
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO fluxes(id,revision,definition) VALUES (?,1,?)", d.ID, body)
	} else if err == nil {
		if expected != actual {
			return FluxRecord{}, ErrConflict
		}
		_, err = tx.ExecContext(ctx, "UPDATE fluxes SET revision=?, definition=? WHERE id=?", actual+1, body, d.ID)
	}
	if err != nil {
		return FluxRecord{}, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO flux_revisions(flux_id,revision,definition) VALUES(?,?,?)", d.ID, expected+1, body); err != nil {
		return FluxRecord{}, err
	}
	return FluxRecord{Definition:d,Revision:expected+1},nil
}

func (s *Store) ListFluxes(ctx context.Context) ([]FluxRecord, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,revision,definition FROM fluxes ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]FluxRecord, 0)
	for rows.Next() {
		var id string
		var rec FluxRecord
		var body []byte
		if err := rows.Scan(&id, &rec.Revision, &body); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(body, &rec.Definition); err != nil {
			return nil, err
		}
		if rec.Definition.ID != id || rec.Revision == 0 {
			return nil, fmt.Errorf("invalid stored Flux %q", id)
		}
		if err := rec.Definition.Validate(); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) Flux(ctx context.Context, id string) (FluxRecord, error) {
	var r FluxRecord
	var b []byte
	err := s.db.QueryRowContext(ctx, "SELECT revision,definition FROM fluxes WHERE id=?", id).Scan(&r.Revision, &b)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, err
	}
	if err = json.Unmarshal(b, &r.Definition); err != nil {
		return r, err
	}
	if r.Definition.ID != id {
		return r, fmt.Errorf("invalid Flux identity")
	}
	return r, r.Definition.Validate()
}
