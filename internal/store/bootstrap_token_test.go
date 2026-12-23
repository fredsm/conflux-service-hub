package store

import (
 "context"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

func TestBootstrapTokenLifecycle(t *testing.T){
 ctx:=context.Background()
 path:=filepath.Join(t.TempDir(),"db")
 s,err:=Open(ctx,path);if err!=nil{t.Fatal(err)};defer s.Close()
 now:=time.Unix(1700000000,0)
 active,err:=s.BootstrapTokenActive(ctx,now);if err!=nil||active{t.Fatal("unexpected initial setup state",err)}
 first,err:=s.IssueBootstrapToken(ctx,now);if err!=nil{t.Fatal(err)}
 second,err:=s.IssueBootstrapToken(ctx,now);if err!=nil||first==second{t.Fatal("rotation failed",err)}
 var stored string
 if err=s.db.QueryRowContext(ctx,"SELECT value FROM platform_settings WHERE key=?",bootstrapTokenKey).Scan(&stored);err!=nil||strings.Contains(stored,second){t.Fatal("raw token persisted",err)}
 if err=s.ConsumeBootstrapToken(ctx,first,"id","admin","hash",now);err==nil{t.Fatal("rotated token accepted")}
 if err=s.ConsumeBootstrapToken(ctx,second,"id","admin","hash",now.Add(BootstrapTokenLifetime));err==nil{t.Fatal("expired token accepted")}
 if err=s.ConsumeBootstrapToken(ctx,second,"id","admin","hash",now);err!=nil{t.Fatal(err)}
 if err=s.ConsumeBootstrapToken(ctx,second,"id2","other","hash",now);err==nil{t.Fatal("token reused")}
 if _,err=s.IssueBootstrapToken(ctx,now);err==nil{t.Fatal("token issued after provisioning")}
 active,err=s.BootstrapTokenActive(ctx,now);if err!=nil||active{t.Fatal("setup still active",err)}
 var count int
 if err=s.db.QueryRowContext(ctx,"SELECT count(*) FROM platform_settings WHERE key=?",bootstrapTokenKey).Scan(&count);err!=nil||count!=0{t.Fatal("token not removed",err)}
 if err=s.Health(ctx);err!=nil{t.Fatal(err)}
}

func TestLocalBootstrapRevokesToken(t *testing.T){
 ctx:=context.Background()
 s,err:=Open(ctx,filepath.Join(t.TempDir(),"db"));if err!=nil{t.Fatal(err)};defer s.Close()
 now:=time.Now()
 raw,err:=s.IssueBootstrapToken(ctx,now);if err!=nil{t.Fatal(err)}
 if err=s.BootstrapAdmin(ctx,"local","admin","hash");err!=nil{t.Fatal(err)}
 if err=s.ConsumeBootstrapToken(ctx,raw,"remote","other","hash",now);err==nil{t.Fatal("local setup did not revoke token")}
 var count int
 if err=s.db.QueryRowContext(ctx,"SELECT count(*) FROM platform_settings WHERE key=?",bootstrapTokenKey).Scan(&count);err!=nil||count!=0{t.Fatal("token not removed",err)}
}
