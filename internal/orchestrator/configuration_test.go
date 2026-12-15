package orchestrator

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func TestDraftAndRollback(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(ctx, filepath.Join(t.TempDir(), "conflux.db"))
	if err != nil { t.Fatal(err) }
	defer s.Close()
	m := New(s, library(t))
	defer m.Close(ctx)
	d := flux.Definition{APIVersion:"conflux/v1alpha1",ID:"test-one",Name:"Original",Type:"test",Runtime:flux.Embedded,Enabled:true}
	if err := m.SaveDraft(ctx,d,0); err != nil { t.Fatal(err) }
	if v,err:=m.List(ctx);err!=nil||len(v)!=0{t.Fatalf("draft activated: %v %v",v,err)}
	if _,err:=m.ActivateDraft(ctx,d.ID);err!=nil{t.Fatal(err)}
	d.Name="Updated"
	if err:=m.SaveDraft(ctx,d,1);err!=nil{t.Fatal(err)}
	if _,err:=m.ActivateDraft(ctx,d.ID);err!=nil{t.Fatal(err)}
	if _,err:=m.ActivateDraft(ctx,d.ID);!errors.Is(err,store.ErrConflict){t.Fatalf("stale draft: %v",err)}
	rec,err:=m.Rollback(ctx,d.ID,1,2)
	if err!=nil||rec.Revision!=3||rec.Definition.Name!="Original"{t.Fatalf("rollback: %+v %v",rec,err)}
	h,err:=s.History(ctx,d.ID)
	if err!=nil||len(h)!=3||h[1].Definition.Name!="Updated"{t.Fatalf("history: %+v %v",h,err)}
	if len(m.Events.Snapshot())<3{t.Fatal("missing lifecycle events")}
}

func TestResourceReferencesFailClosed(t *testing.T){
	ctx:=context.Background()
	s,err:=store.Open(ctx,filepath.Join(t.TempDir(),"conflux.db"))
	if err!=nil{t.Fatal(err)}
	defer s.Close()
	m:=New(s,library(t))
	defer m.Close(ctx)
	d:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:"test-one",Name:"Test",Type:"test",Runtime:flux.Embedded,PolicyRef:"access"}
	if err:=m.ValidateReferences(ctx,d);err==nil{t.Fatal("missing policy accepted")}
	if err:=s.PutResource(ctx,store.Resource{ID:"access",Kind:"storage",Name:"Storage"});err!=nil{t.Fatal(err)}
	if err:=m.ValidateReferences(ctx,d);err==nil{t.Fatal("wrong policy type accepted")}
	if err:=s.PutResource(ctx,store.Resource{ID:"policy",Kind:"policy",Name:"Policy"});err!=nil{t.Fatal(err)}
	d.PolicyRef="policy"
	if err:=m.ValidateReferences(ctx,d);err!=nil{t.Fatal(err)}
	if _,err:=m.Apply(ctx,d,0);err==nil{t.Fatal("unenforced policy accepted")}
}
