package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

func TestUpgradeFromSchemaOne(t *testing.T){
	ctx:=context.Background()
	path:=filepath.Join(t.TempDir(),"conflux.db")
	s,err:=Open(ctx,path)
	if err!=nil{t.Fatal(err)}
	if _,err=s.db.Exec("DROP TABLE flux_revisions; DROP TABLE flux_drafts; DROP TABLE resources; DROP TABLE fluxes; DELETE FROM schema_migrations WHERE version>=2; PRAGMA user_version=1; INSERT INTO platform_settings VALUES ('old','value')");err!=nil{t.Fatal(err)}
	if err=s.Close();err!=nil{t.Fatal(err)}
	s,err=Open(ctx,path)
	if err!=nil{t.Fatal(err)}
	defer s.Close()
	var value string
	if err=s.db.QueryRow("SELECT value FROM platform_settings WHERE key='old'").Scan(&value);err!=nil || value!="value"{t.Fatalf("old settings lost: %v",err)}
	d:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:"test-one",Name:"Test",Type:"test",Runtime:flux.Embedded}
	if _,err=s.SaveFlux(ctx,d,0);err!=nil{t.Fatal(err)}
	if _,err=s.SaveFlux(ctx,d,0);!errors.Is(err,ErrConflict){t.Fatalf("expected conflict: %v",err)}
	d.Name="Updated"
	if _,err=s.SaveFlux(ctx,d,1);err!=nil{t.Fatal(err)}
	rows,err:=s.ListFluxes(ctx)
	if err!=nil || len(rows)!=1 || rows[0].Revision!=2 || rows[0].Definition.Name!="Updated"{t.Fatalf("unexpected registry: %+v %v",rows,err)}
}
