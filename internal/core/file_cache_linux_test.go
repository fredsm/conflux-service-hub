//go:build linux

package core

import (
 "context"
 "encoding/json"
 "fmt"
 "net/http/httptest"
 "testing"
 "time"

 "github.com/fredsm/conflux-service-hub/internal/connectivity"
 "github.com/fredsm/conflux-service-hub/internal/flux"
 "github.com/fredsm/conflux-service-hub/internal/runtime"
 "github.com/fredsm/conflux-service-hub/internal/store"
)

type fileCacheProbe struct{ app *App; ids []string; revisions []uint64 }
func newFileCacheProbe(t *testing.T,app *App,actor store.SessionActor,now time.Time)*fileCacheProbe{
 t.Helper();ctx:=context.Background();p:=&fileCacheProbe{app:app}
 for i,mode:=range []string{connectivity.CacheMemory,connectivity.CacheDisk}{
  id:=fmt.Sprintf("file-cdn-%d",i)
  policy:=connectivity.CachePolicy{Mode:mode,MaxBytes:1<<20,MaxObjectBytes:65536,DefaultTTLSeconds:60,MaxTTLSeconds:120}
  if i==1{policy.CacheRanges=true;policy.SegmentBytes=65536}
  resource:=connectivity.Definition{ID:id+"-cache",Name:id,Kind:connectivity.CachePolicyKind,Configuration:connectivity.Configuration{CachePolicy:&policy}}
  if _,e:=app.Store.PutConnectivity(ctx,actor,resource,0,now);e!=nil{t.Fatal(e)}
  def:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:id,Name:id,Type:flux.CDNType,Runtime:flux.Embedded,Enabled:true,ResourceRefs:[]string{"files-root",resource.ID},Settings:json.RawMessage(fmt.Sprintf(`{"sources":[{"kind":"local","resource_id":"files-root"}],"cache_policy_id":%q,"max_response_bytes":65536}`,resource.ID))}
  rec,e:=app.Orchestrator.Apply(ctx,def,0);if e!=nil{t.Fatal(e)}
  p.ids=append(p.ids,id);p.revisions=append(p.revisions,rec.Revision)
 }
 return p
}
func(p *fileCacheProbe) read(t *testing.T,name,body string,status int){
 t.Helper()
 for i,id:=range p.ids{
  req:=httptest.NewRequest("GET","/cdn/"+name,nil)
  expected:=body;code:=status
  if i==1&&status==200{req.Header.Set("Range","bytes=0-1");expected=body[:2];code=206}
  req=req.WithContext(runtime.WithAdmittedRoute(req.Context(),connectivity.Route{FluxID:id,PathPrefix:"/cdn",Action:"read"}))
  w:=httptest.NewRecorder()
  if !p.app.Orchestrator.DispatchHTTP(id,p.revisions[i],w,req)||w.Code!=code||status==200&&w.Body.String()!=expected{t.Fatalf("%s %s: %d %q",id,name,w.Code,w.Body.String())}
 }
}
func(p *fileCacheProbe) warm(t *testing.T,name,body string){
 t.Helper();p.read(t,name,body,200);p.read(t,name,body,200)
 for _,id:=range p.ids{m:=p.app.Orchestrator.HTTPMetrics(id);if !m.Available||m.Counters.CacheEntries==0||m.Counters.CacheHits+m.Counters.CacheRangeHits==0{t.Fatalf("cache not warm: %+v",m.Counters)}}
}
func(p *fileCacheProbe) retired(t *testing.T){
 t.Helper()
 for _,id:=range p.ids{m:=p.app.Orchestrator.HTTPMetrics(id);if !m.Available||m.Counters.CacheEntries!=0||m.Counters.CacheLocalInvalidations==0{t.Fatalf("local cache not retired: %+v",m.Counters)}}
}
