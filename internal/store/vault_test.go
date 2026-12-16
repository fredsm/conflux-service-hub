package store

import(
 "bytes"
 "context"
 "errors"
 "os"
 "path/filepath"
 "testing"
 "time"
 "github.com/fredsm/conflux-service-hub/internal/flux"
 "github.com/fredsm/conflux-service-hub/internal/security"
 "github.com/fredsm/conflux-service-hub/internal/vault"
)
func TestVaultLifecycle(t *testing.T){
 ctx:=context.Background();path:=filepath.Join(t.TempDir(),"db");now:=time.Now()
 s,e:=Open(ctx,path);if e!=nil{t.Fatal(e)};defer s.Close()
 dir:=vault.DefaultKeyDir(path);keys:=vault.NewKeyring(dir)
 v,e:=OpenVault(ctx,s,keys,now);if e!=nil{t.Fatal(e)}
 if e=s.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
 c,e:=s.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
 a:=SessionActor{UserID:c.UserID,TokenHash:[]byte("human-session")}
 if _,e=s.CompleteLogin(ctx,c,"human-session",a.TokenHash,now);e!=nil{t.Fatal(e)}
 raw:=[]byte(`"test-secret-unique"`)
 rec,e:=v.Create(ctx,a,VaultCreate{ID:"upstream",Type:"api-key",Name:"Upstream",Value:raw},now);if e!=nil{t.Fatal(e)}
 var ciphertext []byte
 if e=s.db.QueryRow("SELECT ciphertext FROM vault_records WHERE id=?",rec.ID).Scan(&ciphertext);e!=nil||bytes.Contains(ciphertext,raw){t.Fatal("plaintext stored")}
 ref:="vault://upstream";p:=security.Principal{Kind:security.Flux,ID:"route"}
 if _,e=v.Resolve(ctx,p,ref,now);!errors.Is(e,ErrDenied){t.Fatalf("ungranted: %v",e)}
 if e=v.SetGrant(ctx,a,rec.ID,p.ID,true,now);e!=nil{t.Fatal(e)}
 d:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:p.ID,Name:"Route",Type:"proxy",Runtime:flux.Embedded,Enabled:true,SecretRefs:[]string{ref}}
 if _,e=s.SaveFlux(ctx,d,0);e!=nil{t.Fatal(e)}
 resolve:=func(want []byte){t.Helper();b,e:=v.Resolve(ctx,p,ref,now);defer clear(b);if e!=nil||!bytes.Equal(b,want){t.Fatalf("resolution failed: %v",e)}}
 resolve(raw)
 if _,e=v.Resolve(ctx,security.Principal{Kind:security.Human,ID:p.ID},ref,now);!errors.Is(e,ErrDenied){t.Fatal("human resolve")}
 if n,e:=v.RotateKey(ctx,now);e!=nil||n!=2{t.Fatalf("key rotate %d %v",n,e)}
 resolve(raw)
 next:=[]byte(`"rotated-value"`);rec,e=v.Rotate(ctx,a,rec.ID,rec.Revision,next,now);if e!=nil{t.Fatal(e)}
 resolve(next)
 versions,e:=v.Versions(ctx,rec.ID,0,50);if e!=nil||len(versions)!=2||versions[0].KeyVersion!=1||versions[1].KeyVersion!=2{t.Fatalf("versions %+v %v",versions,e)}
 no:=false;rec,e=v.Update(ctx,a,rec.ID,VaultUpdate{Enabled:&no,ExpectedRevision:rec.Revision},now);if e!=nil{t.Fatal(e)}
 if _,e=v.Resolve(ctx,p,ref,now);!errors.Is(e,ErrDenied){t.Fatal("disabled resolve")}
 if e=v.SetGrant(ctx,a,rec.ID,p.ID,false,now);e!=nil{t.Fatal(e)}
 if e=v.Delete(ctx,a,rec.ID,rec.Revision,now);!errors.Is(e,ErrVaultConflict){t.Fatalf("reference deletion: %v",e)}
 keyfile:=filepath.Join(dir,"key-0000000001");backup,e:=os.ReadFile(keyfile);if e!=nil{t.Fatal(e)};defer clear(backup)
 if e=os.Remove(keyfile);e!=nil{t.Fatal(e)}
 if _,e=OpenVault(ctx,s,keys,now);!errors.Is(e,vault.ErrKey){t.Fatalf("missing key accepted: %v",e)}
 if e=os.WriteFile(keyfile,backup,0600);e!=nil{t.Fatal(e)}
 if _,e=OpenVault(ctx,s,keys,now);e!=nil{t.Fatal(e)}
}
