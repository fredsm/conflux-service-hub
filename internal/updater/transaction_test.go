package updater
import("context";"errors";"os";"path/filepath";"testing";"github.com/fredsm/conflux-service-hub/internal/store")
type fakeService struct{fail string}
func(fakeService)Stop(context.Context)error{return nil}
func(fakeService)Start(context.Context)error{return nil}
func(s fakeService)Healthy(_ context.Context,v string)error{if v==s.fail{return errors.New("unhealthy")};return nil}
func TestActivationRollback(t *testing.T){
 for _,fail:=range []string{"","v1.1.0"}{t.Run("candidate"+fail,func(t *testing.T){
 ctx:=context.Background();root:=t.TempDir();state:=t.TempDir()
 if err:=os.Mkdir(filepath.Join(state,"backups"),0700);err!=nil{t.Fatal(err)}
 for _,v:=range []string{"v1.0.0","v1.1.0"}{
 d:=filepath.Join(root,"releases",v);if err:=os.MkdirAll(d,0755);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(d,"conflux"),[]byte(v),0755);err!=nil{t.Fatal(err)}
 }
 if err:=switchRelease(root,"v1.0.0");err!=nil{t.Fatal(err)}
 db:=filepath.Join(state,"live.db");s,err:=store.Open(ctx,db);if err!=nil{t.Fatal(err)};if err=s.Close();err!=nil{t.Fatal(err)}
 err=ActivateSchema(ctx,root,state,db,"v1.1.0",store.SchemaVersion,fakeService{fail:fail})
 want:="v1.1.0";if fail!=""{want="v1.0.0";if err==nil{t.Fatal("expected failure")}}else if err!=nil{t.Fatal(err)}
 got,err:=currentVersion(root);if err!=nil||got!=want{t.Fatalf("current %s, want %s: %v",got,want,err)}
 })}
}
