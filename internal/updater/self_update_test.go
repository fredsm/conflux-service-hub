package updater

import (
 "crypto/ed25519"
 "crypto/rand"
 "crypto/x509"
 "encoding/json"
 "encoding/pem"
 "os"
 "path/filepath"
 "runtime"
 "testing"

 "github.com/fredsm/conflux-service-hub/internal/updatecontrol"
)

func TestSignedIndependentUpdaterManifest(t *testing.T){
 pub,priv,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 der,e:=x509.MarshalPKIXPublicKey(pub);if e!=nil{t.Fatal(e)}
 key:=pem.EncodeToMemory(&pem.Block{Type:"PUBLIC KEY",Bytes:der})
 binary:=[]byte("signed candidate")
 m:=Manifest{Format:1,Version:"v3.0.0",Schema:99,UpdateProtocol:8,Channel:"stable",
 Updater:&UpdaterRelease{Version:"v2.1.0",ReplacementProtocol:1,Assets:[]Asset{{Name:"conflux-updater-v2.1.0-"+runtime.GOOS+"-"+runtime.GOARCH,OS:runtime.GOOS,Arch:runtime.GOARCH,Size:int64(len(binary)),SHA256:hashBytes(binary)}}}}
 sign:=func()(raw,sig []byte){raw,e=json.Marshal(m);if e!=nil{t.Fatal(e)};return raw,ed25519.Sign(priv,raw)}
 raw,sig:=sign()
 _,a,e:=VerifyUpdater(raw,sig,key);if e!=nil{t.Fatal(e)}
 if e=CheckPackage(a,binary);e!=nil{t.Fatal(e)}
 if CheckPackage(a,[]byte("changed"))==nil{t.Fatal("tampered binary accepted")}
 if _,_,e=Verify(raw,sig,key);e==nil{t.Fatal("unknown Core protocol accepted")}
 raw[0]^=1;if _,_,e=VerifyUpdater(raw,sig,key);e==nil{t.Fatal("tampered manifest accepted")}
 m.Updater.ReplacementProtocol=2;raw,sig=sign();if _,_,e=VerifyUpdater(raw,sig,key);e==nil{t.Fatal("unknown replacement protocol accepted")}
 m.Updater.ReplacementProtocol=1;m.Channel="development";raw,sig=sign();if _,_,e=VerifyUpdater(raw,sig,key);e==nil{t.Fatal("preview updater accepted")}
}

func TestUpdaterGuardRestoresInterruptedSwap(t *testing.T){
 root,state:=t.TempDir(),t.TempDir()
 if e:=os.Mkdir(filepath.Join(root,"updater"),0700);e!=nil{t.Fatal(e)}
 if e:=os.Mkdir(replacementDir(state),0700);e!=nil{t.Fatal(e)}
 old,next:=[]byte("trusted old"),[]byte("signed next")
 if e:=atomicWrite(previousUpdater(root),old,0700);e!=nil{t.Fatal(e)}
 if e:=atomicWrite(updaterPath(root),next,0755);e!=nil{t.Fatal(e)}
 x:=replacement{UpdaterReplacement:updatecontrol.UpdaterReplacement{Previous:"v1.0.0",Next:"v1.1.0",Phase:"starting"},OldSHA:hashBytes(old),NewSHA:hashBytes(next)}
 if e:=saveReplacement(replacementDir(state),&x);e!=nil{t.Fatal(e)}
 if replacementPending(state)==nil{t.Fatal("allowed concurrent Core transaction")}
 lock,e:=lockUpdates(root);if e!=nil{t.Fatal(e)}
 if e=GuardUpdaterStart(root,state);e!=nil{unlockUpdates(lock);t.Fatal(e)}
 if _,e=checkFileDigest(updaterPath(root),x.NewSHA);e!=nil{unlockUpdates(lock);t.Fatal(e)}
 unlockUpdates(lock)
 if e=GuardUpdaterStart(root,state);e!=nil{t.Fatal(e)}
 if _,e=checkFileDigest(updaterPath(root),x.OldSHA);e!=nil{t.Fatal(e)}
 got,e:=readReplacement(state);if e!=nil||got.Phase!="rolled-back"{t.Fatalf("journal: %+v %v",got,e)}
 if e=replacementPending(state);e!=nil{t.Fatal(e)}
}
func TestUpdaterGuardRejectsTamperedBackup(t *testing.T){
 root,state:=t.TempDir(),t.TempDir()
 if e:=os.Mkdir(filepath.Join(root,"updater"),0700);e!=nil{t.Fatal(e)}
 if e:=os.Mkdir(replacementDir(state),0700);e!=nil{t.Fatal(e)}
 old,next:=[]byte("trusted old"),[]byte("signed next")
 if e:=atomicWrite(previousUpdater(root),[]byte("tampered"),0700);e!=nil{t.Fatal(e)}
 if e:=atomicWrite(updaterPath(root),next,0755);e!=nil{t.Fatal(e)}
 x:=replacement{UpdaterReplacement:updatecontrol.UpdaterReplacement{Previous:"v1.0.0",Next:"v1.1.0",Phase:"switching"},OldSHA:hashBytes(old),NewSHA:hashBytes(next)}
 if e:=saveReplacement(replacementDir(state),&x);e!=nil{t.Fatal(e)}
 if GuardUpdaterStart(root,state)==nil{t.Fatal("untrusted previous executable restored")}
 if _,e:=checkFileDigest(updaterPath(root),x.NewSHA);e!=nil{t.Fatal(e)}
}
