package orchestrator

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

type fake struct { running bool; fail bool }
func (f *fake) Start(context.Context) error {
	if f.fail {return errors.New("test failure")}
	f.running=true
	return nil
}
func (f *fake) Stop(context.Context) error {f.running=false;return nil}

func library(t *testing.T)*runtime.Library{
	t.Helper()
	l:=runtime.NewLibrary()
	err:=l.Register(flux.Capability{ID:"test",Name:"Test",Category:"Testing"},func(d flux.Definition)(runtime.Instance,error){
		return &fake{fail:d.Name=="fail"},nil
	})
	if err!=nil{t.Fatal(err)}
	return l
}

func TestLifecycleAndRecovery(t *testing.T){
	ctx:=context.Background()
	path:=filepath.Join(t.TempDir(),"conflux.db")
	s,err:=store.Open(ctx,path)
	if err!=nil{t.Fatal(err)}
	m:=New(s,library(t))
	d:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:"test-one",Name:"Test",Type:"test",Runtime:flux.Embedded,Enabled:true}
	rec,err:=m.Apply(ctx,d,0)
	if err!=nil || rec.Revision!=1{t.Fatalf("apply: %+v %v",rec,err)}
	check:=func(m *Manager,desired,observed uint64,state flux.State,failed bool){
		t.Helper()
		v,err:=m.List(ctx)
		if err!=nil || len(v)!=1{t.Fatalf("list: %+v %v",v,err)}
		if v[0].DesiredRevision!=desired || v[0].Observed.Revision!=observed || v[0].Observed.State!=state || v[0].ReconcileFailed!=failed{t.Fatalf("status: %+v",v[0])}
	}
	check(m,1,1,flux.Running,false)
	if _,err=m.Apply(ctx,d,0);!errors.Is(err,store.ErrConflict){t.Fatalf("conflict: %v",err)}
	d.Name="fail"
	rec,err=m.Apply(ctx,d,1)
	if err==nil || rec.Revision!=2{t.Fatalf("expected activation failure: %+v %v",rec,err)}
	check(m,2,1,flux.Running,true)
	d.Name="fixed"
	d.Enabled=false
	if _,err=m.Apply(ctx,d,2);err!=nil{t.Fatal(err)}
	check(m,3,3,flux.Stopped,false)
	d.Enabled=true
	if _,err=m.Apply(ctx,d,3);err!=nil{t.Fatal(err)}
	if err=m.Close(ctx);err!=nil{t.Fatal(err)}
	if err=s.Close();err!=nil{t.Fatal(err)}
	s,err=store.Open(ctx,path)
	if err!=nil{t.Fatal(err)}
	defer s.Close()
	m=New(s,library(t))
	defer m.Close(ctx)
	if err=m.Restore(ctx);err!=nil{t.Fatal(err)}
	check(m,4,4,flux.Running,false)
}

func TestUnavailableCapabilityNotPersisted(t *testing.T){
	ctx:=context.Background()
	s,err:=store.Open(ctx,filepath.Join(t.TempDir(),"conflux.db"))
	if err!=nil{t.Fatal(err)}
	defer s.Close()
	m:=New(s,library(t))
	defer m.Close(ctx)
	d:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:"cdn-one",Name:"CDN",Type:"cdn",Runtime:flux.Embedded,Enabled:true}
	if _,err=m.Apply(ctx,d,0);err==nil{t.Fatal("accepted unavailable capability")}
	rows,err:=s.ListFluxes(ctx)
	if err!=nil || len(rows)!=0{t.Fatalf("unexpected records: %v %v",rows,err)}
}

func TestWorkerPlacementCannotReplaceEmbedded(t *testing.T){
 ctx:=context.Background()
 s,e:=store.Open(ctx,filepath.Join(t.TempDir(),"db"));if e!=nil{t.Fatal(e)};defer s.Close()
 l:=runtime.NewLibrary()
 if e=l.Register(flux.Capability{ID:"cdn",Name:"Test CDN",Category:"Testing"},func(flux.Definition)(runtime.Instance,error){return &fake{},nil});e!=nil{t.Fatal(e)}
 m:=New(s,l);defer m.Close(ctx)
 d:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:"demo",Name:"Demo",Type:"cdn",Runtime:flux.Embedded,Enabled:true}
 if _,e=m.Apply(ctx,d,0);e!=nil{t.Fatal(e)}
 d.Runtime=flux.DedicatedWorker
 if _,e=m.Apply(ctx,d,1);!errors.Is(e,flux.ErrPlacement){t.Fatal("worker execution was not fenced",e)}
 rows,e:=m.List(ctx);if e!=nil||len(rows)!=1||rows[0].Runtime!=flux.Embedded||rows[0].DesiredRevision!=1||rows[0].Observed.Revision!=1||rows[0].Observed.State!=flux.Running{t.Fatal(rows,e)}
}
