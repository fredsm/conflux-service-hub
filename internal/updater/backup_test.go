package updater

import (
 "context"
 "path/filepath"
 "testing"
 "github.com/fredsm/conflux-service-hub/internal/store"
)
func TestBackup(t *testing.T){
 ctx:=context.Background()
 dir:=t.TempDir()
 source:=filepath.Join(dir,"live.db")
 s,err:=store.Open(ctx,source);if err!=nil{t.Fatal(err)};defer s.Close()
 dest:=filepath.Join(dir,"backup.db")
 if err=Backup(ctx,source,dest);err!=nil{t.Fatal(err)}
 if schema,err:=inspect(ctx,dest);err!=nil||schema!=store.SchemaVersion{t.Fatalf("schema %d: %v",schema,err)}
 if Backup(ctx,source,dest)==nil{t.Fatal("overwrote backup")}
}
