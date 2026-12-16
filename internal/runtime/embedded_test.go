package runtime

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"time"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

type testInstance struct { running bool }
func (i *testInstance) Start(context.Context)error{i.running=true;return nil}
func (i *testInstance) Stop(context.Context)error{i.running=false;return nil}

func TestIndependentInstances(t *testing.T){
	ctx:=context.Background()
	l:=NewLibrary()
	c:=flux.Capability{ID:"test",Name:"Test",Category:"Testing"}
	f:=func(flux.Definition)(Instance,error){return &testInstance{},nil}
	if err:=l.Register(c,f);err!=nil{t.Fatal(err)}
	if err:=l.Register(c,f);err==nil{t.Fatal("duplicate registration accepted")}
	e:=NewEmbedded(l)
	defer e.Close(ctx)
	for _,id:=range []string{"one","two"}{
		d:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:id,Name:id,Type:"test",Runtime:flux.Embedded,Enabled:true}
		if err:=e.Apply(ctx,d,1);err!=nil{t.Fatal(err)}
	}
	if err:=e.Stop(ctx,"one");err!=nil{t.Fatal(err)}
	a,err:=e.Status(ctx,"one")
	if err!=nil || a.State!=flux.Stopped{t.Fatalf("one: %+v %v",a,err)}
	b,err:=e.Status(ctx,"two")
	if err!=nil || b.State!=flux.Running{t.Fatalf("two: %+v %v",b,err)}
	if err:=e.Start(ctx,"one");err!=nil{t.Fatal(err)}
	a,err=e.Status(ctx,"one")
	if err!=nil || a.State!=flux.Running{t.Fatalf("restart: %+v %v",a,err)}
}


type leasedHTTP struct{entered,release chan struct{}}
func(*leasedHTTP)Start(context.Context)error{return nil}
func(*leasedHTTP)Stop(context.Context)error{return nil}
func(i *leasedHTTP)ServeHTTP(w http.ResponseWriter,r *http.Request){close(i.entered);<-i.release;w.WriteHeader(204)}

func TestDispatchLeaseFencesRevisionAndStop(t *testing.T){
	ctx:=context.Background();l:=NewLibrary()
	i:=&leasedHTTP{entered:make(chan struct{}),release:make(chan struct{})}
	if err:=l.Register(flux.Capability{ID:"http-test",Name:"HTTP test",Category:"Testing"},func(flux.Definition)(Instance,error){return i,nil});err!=nil{t.Fatal(err)}
	e:=NewEmbedded(l);defer e.Close(ctx)
	d:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:"http",Name:"HTTP",Type:"http-test",Runtime:flux.Embedded,Enabled:true}
	if err:=e.Apply(ctx,d,1);err!=nil{t.Fatal(err)}
	w:=httptest.NewRecorder();r:=httptest.NewRequest("GET","/hello",nil)
	if e.DispatchHTTP(d.ID,2,w,r){t.Fatal("stale desired revision dispatched")}
	done:=make(chan bool,1);go func(){done<-e.DispatchHTTP(d.ID,1,w,r)}()
	select{case <-i.entered:case <-time.After(time.Second):t.Fatal("request not admitted")}
	stop,cancel:=context.WithTimeout(ctx,20*time.Millisecond);defer cancel()
	err:=e.Stop(stop,d.ID)
	close(i.release)
	if !<-done{t.Fatal("request dropped")}
	if !errors.Is(err,context.DeadlineExceeded){t.Fatalf("stop while leased: %v",err)}
	st,err:=e.Status(ctx,d.ID);if err!=nil||st.State!=flux.Running{t.Fatal("failed stop changed observed state")}
	if err=e.Stop(ctx,d.ID);err!=nil{t.Fatal(err)}
	if e.DispatchHTTP(d.ID,1,w,r){t.Fatal("stopped instance dispatched")}
}
