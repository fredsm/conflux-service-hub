package runtime

import (
	"context"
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
