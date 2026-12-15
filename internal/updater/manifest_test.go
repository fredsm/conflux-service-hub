package updater

import (
 "crypto/ed25519"
 "crypto/rand"
 "crypto/x509"
 "crypto/sha256"
 "encoding/pem"
 "encoding/json"
 "encoding/hex"
 "runtime"
 "testing"
)
func TestVerify(t *testing.T){
 pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
 der,err:=x509.MarshalPKIXPublicKey(pub);if err!=nil{t.Fatal(err)}
 key:=pem.EncodeToMemory(&pem.Block{Type:"PUBLIC KEY",Bytes:der})
 data:=[]byte("package")
 sum:=sha256.Sum256(data)
 a:=Asset{Name:"conflux-v1.0.0-"+runtime.GOOS+"-"+runtime.GOARCH+".tar.gz",OS:runtime.GOOS,Arch:runtime.GOARCH,Size:int64(len(data)),SHA256:hex.EncodeToString(sum[:])}
 raw,err:=json.Marshal(Manifest{Format:1,Version:"v1.0.0",Schema:3,Assets:[]Asset{a}});if err!=nil{t.Fatal(err)}
 sig:=ed25519.Sign(priv,raw)
 _,asset,err:=Verify(raw,sig,key);if err!=nil{t.Fatal(err)}
 if err=CheckPackage(asset,data);err!=nil{t.Fatal(err)}
 if CheckPackage(asset,[]byte("tampered"))==nil{t.Fatal("accepted tampering")}
 raw[0]^=1
 if _,_,err=Verify(raw,sig,key);err==nil{t.Fatal("accepted invalid signature")}
}
