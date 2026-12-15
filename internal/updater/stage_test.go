package updater
import("archive/tar";"bytes";"compress/gzip";"crypto/sha256";"encoding/hex";"os";"path/filepath";"testing")
func TestStageAndSwitch(t *testing.T){
 root:=t.TempDir()
 if err:=os.Mkdir(filepath.Join(root,"releases"),0755);err!=nil{t.Fatal(err)}
 var b bytes.Buffer
 gz:=gzip.NewWriter(&b);tw:=tar.NewWriter(gz)
 if err:=tw.WriteHeader(&tar.Header{Name:"conflux",Mode:0755,Size:3,Typeflag:tar.TypeReg});err!=nil{t.Fatal(err)}
 if _,err:=tw.Write([]byte("abc"));err!=nil{t.Fatal(err)}
 if err:=tw.Close();err!=nil{t.Fatal(err)};if err:=gz.Close();err!=nil{t.Fatal(err)}
 sum:=sha256.Sum256(b.Bytes())
 a:=Asset{Size:int64(b.Len()),SHA256:hex.EncodeToString(sum[:])}
 m:=Manifest{Version:"v1.0.0"}
 if err:=Stage(root,m,a,b.Bytes());err!=nil{t.Fatal(err)}
 if _,err:=os.Lstat(filepath.Join(root,"current"));!os.IsNotExist(err){t.Fatal("stage activated release")}
 if Stage(root,m,a,b.Bytes())==nil{t.Fatal("overwrote release")}
 if err:=switchRelease(root,m.Version);err!=nil{t.Fatal(err)}
 got,err:=os.ReadFile(filepath.Join(root,"current","conflux"));if err!=nil||string(got)!="abc"{t.Fatalf("bad switch: %s %v",got,err)}
}
