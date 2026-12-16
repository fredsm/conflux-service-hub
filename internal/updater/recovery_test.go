package updater
import("context";"os";"path/filepath";"testing";"github.com/fredsm/conflux-service-hub/internal/store")
func TestInterruptedRecoveryAndHistory(t *testing.T){
 ctx:=context.Background();root:=t.TempDir();state:=t.TempDir()
 for _,d:=range []string{"backups","updates"}{if e:=os.Mkdir(filepath.Join(state,d),0700);e!=nil{t.Fatal(e)}}
 for _,v:=range []string{"v1.0.0","v1.1.0"}{
  d:=filepath.Join(root,"releases",v);if e:=os.MkdirAll(d,0755);e!=nil{t.Fatal(e)}
  if e:=os.WriteFile(filepath.Join(d,"conflux"),[]byte(v),0755);e!=nil{t.Fatal(e)}
 }
 if e:=switchRelease(root,"v1.1.0");e!=nil{t.Fatal(e)}
 db:=filepath.Join(state,"live.db");s,e:=store.Open(ctx,db);if e!=nil{t.Fatal(e)};if e=s.Close();e!=nil{t.Fatal(e)}
 tx:=Transaction{Previous:"v1.0.0",Next:"v1.1.0",Phase:"starting",PreviousSchema:store.SchemaVersion,NextSchema:store.SchemaVersion,Backup:filepath.Join(state,"backups","sample.db")}
 if e=saveTransaction(filepath.Join(state,"transaction.json"),tx);e!=nil{t.Fatal(e)}
 h,e:=ReadHistory(root,state);if e!=nil||h.Pending==nil{t.Fatalf("missing transaction: %v",e)}
 if e=Recover(ctx,root,state,db,fakeService{});e!=nil{t.Fatal(e)}
 h,e=ReadHistory(root,state);if e!=nil||h.Current!="v1.0.0"||h.Pending!=nil||len(h.Completed)!=1||h.Completed[0].Phase!="rolled-back"{t.Fatalf("unexpected history: %+v %v",h,e)}
 if e=Recover(ctx,root,state,db,fakeService{});e!=nil{t.Fatal(e)}
}
