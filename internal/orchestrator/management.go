package orchestrator

import (
 "context"
 "errors"
 "time"

 "github.com/fredsm/conflux-service-hub/internal/flux"
 "github.com/fredsm/conflux-service-hub/internal/runtime"
 "github.com/fredsm/conflux-service-hub/internal/store"
)

var ErrInvalidFlux=errors.New("invalid or unavailable Flux configuration")
var ErrActivation=errors.New("desired revision saved but activation failed")

func(m *Manager) ValidateManaged(ctx context.Context,d flux.Definition)error{
 if flux.ValidateManagedSettings(d)!=nil{return ErrInvalidFlux}
 if e:=m.validate(ctx,d);e!=nil{return ErrInvalidFlux};return nil
}
// PrepareHTTPDraft verifies typed configuration separately from activation.
func(m *Manager) PrepareHTTPDraft(ctx context.Context,d flux.Definition)(runtime.PreparedHTTP,error){
 return m.library.PrepareHTTP(ctx,d)
}
func(m *Manager) PrepareCDNDraft(ctx context.Context,d flux.Definition)(runtime.PreparedCDN,error){
 return m.library.PrepareCDN(ctx,d)
}
func(m *Manager) SaveManagedDraft(ctx context.Context,a store.SessionActor,d flux.Definition,base uint64,token string,now time.Time)(store.ManagedDraft,error){
 m.mu.Lock();defer m.mu.Unlock()
 if m.closed{return store.ManagedDraft{},ErrActivation}
 return m.store.SaveManagedDraft(ctx,a,d,base,token,now)
}
func(m *Manager) DeleteManagedDraft(ctx context.Context,a store.SessionActor,id,token string,now time.Time)error{
 m.mu.Lock();defer m.mu.Unlock()
 if m.closed{return ErrActivation};return m.store.DeleteManagedDraft(ctx,a,id,token,now)
}
func(m *Manager) applyManaged(ctx context.Context,a store.SessionActor,d flux.Definition,expected uint64,now time.Time)(store.FluxRecord,error){
 return m.applyManagedChange(ctx,a,d,expected,now,false)
}
func(m *Manager) applyManagedChange(ctx context.Context,a store.SessionActor,d flux.Definition,expected uint64,now time.Time,stop bool)(store.FluxRecord,error){
 if m.closed{return store.FluxRecord{},ErrActivation}
 if e:=m.store.CheckFluxActor(ctx,a,now);e!=nil{return store.FluxRecord{},e}
 if e:=m.ValidateManaged(ctx,d);e!=nil{return store.FluxRecord{},e}
 var rec store.FluxRecord;var e error
 if stop{rec,e=m.store.StopFluxAuthorized(ctx,a,d,expected,now)}else{rec,e=m.store.SaveFluxAuthorized(ctx,a,d,expected,now)};if e!=nil{return rec,e}
 e=m.applyRevision(ctx,d,rec.Revision);m.failures[d.ID]=e!=nil;m.Events.Record("orchestrator",d.ID,"apply",e==nil)
 if e!=nil{return rec,ErrActivation};return rec,nil
}
func(m *Manager) ActivateManagedDraft(ctx context.Context,a store.SessionActor,id,token string,now time.Time)(store.FluxRecord,error){
 m.mu.Lock();defer m.mu.Unlock()
 d,e:=m.store.ManagedDraft(ctx,id);if e!=nil{return store.FluxRecord{},e};if d.Token!=token{return store.FluxRecord{},store.ErrConflict}
 if d.Definition.Runtime!=flux.Embedded&&m.workers.Load()==nil{return store.FluxRecord{},ErrInvalidFlux}
 if d.Definition.Type==flux.CDNType{
  if e=m.store.CheckFluxActor(ctx,a,now);e!=nil{return store.FluxRecord{},e}
  if _,e=m.PrepareCDNDraft(ctx,d.Definition);e!=nil{return store.FluxRecord{},ErrInvalidFlux}
 }
 return m.applyManaged(ctx,a,d.Definition,d.BaseRevision,now)
}
func(m *Manager) RollbackManaged(ctx context.Context,a store.SessionActor,id string,target,expected uint64,now time.Time)(store.FluxRecord,error){
 m.mu.Lock();defer m.mu.Unlock()
 rec,e:=m.store.Revision(ctx,id,target);if e!=nil{return rec,e};return m.applyManaged(ctx,a,rec.Definition,expected,now)
}
func(m *Manager) SetEnabledManaged(ctx context.Context,a store.SessionActor,id string,enabled bool,expected uint64,now time.Time)(store.FluxRecord,error){
 m.mu.Lock();defer m.mu.Unlock()
 rec,e:=m.store.Flux(ctx,id);if e!=nil{return rec,e};if rec.Revision!=expected{return store.FluxRecord{},store.ErrConflict};rec.Definition.Enabled=enabled
 return m.applyManagedChange(ctx,a,rec.Definition,expected,now,!enabled)
}
