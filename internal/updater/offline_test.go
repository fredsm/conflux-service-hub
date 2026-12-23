package updater

import (
 "archive/tar"
 "bytes"
 "compress/gzip"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/sha256"
 "crypto/x509"
 "encoding/hex"
 "encoding/json"
 "encoding/pem"
 "os"
 "path/filepath"
 "runtime"
 "testing"
)

func packageBytes(t *testing.T,extra string)[]byte{
 t.Helper()
 var b bytes.Buffer
 gz:=gzip.NewWriter(&b);tw:=tar.NewWriter(gz)
 for _,name:=range []string{"conflux","conflux-updater","deployments/install.sh","deployments/conflux.env","deployments/systemd/conflux.service",extra}{
  if name==""{continue}
  if err:=tw.WriteHeader(&tar.Header{Name:name,Mode:0755,Size:3,Typeflag:tar.TypeReg});err!=nil{t.Fatal(err)}
  if _,err:=tw.Write([]byte("abc"));err!=nil{t.Fatal(err)}
 }
 if err:=tw.Close();err!=nil{t.Fatal(err)};if err:=gz.Close();err!=nil{t.Fatal(err)}
 return b.Bytes()
}

func signedOffline(t *testing.T,dir string,data []byte)([]byte,Asset){
 t.Helper()
 pub,priv,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 der,e:=x509.MarshalPKIXPublicKey(pub);if e!=nil{t.Fatal(e)}
 key:=pem.EncodeToMemory(&pem.Block{Type:"PUBLIC KEY",Bytes:der})
 sum:=sha256.Sum256(data)
 a:=Asset{Name:"conflux-v1.0.0-"+runtime.GOOS+"-"+runtime.GOARCH+".tar.gz",OS:runtime.GOOS,Arch:runtime.GOARCH,Size:int64(len(data)),SHA256:hex.EncodeToString(sum[:])}
 raw,e:=json.Marshal(Manifest{Format:1,Version:"v1.0.0",Schema:3,Assets:[]Asset{a}});if e!=nil{t.Fatal(e)}
 for n,b:=range map[string][]byte{"manifest.json":raw,"manifest.sig":ed25519.Sign(priv,raw),a.Name:data}{
  if e=os.WriteFile(filepath.Join(dir,n),b,0600);e!=nil{t.Fatal(e)}
 }
 return key,a
}
func TestOfflineWorkflow(t *testing.T){
 dir:=t.TempDir();pub,a:=signedOffline(t,dir,packageBytes(t,""))
 m,a,data,e:=LoadOffline(dir,pub);if e!=nil{t.Fatal(e)}
 root:=t.TempDir();if e=os.Mkdir(filepath.Join(root,"releases"),0755);e!=nil{t.Fatal(e)}
 if e=StageVerified(root,m,a,data);e!=nil{t.Fatal(e)}
 if e=StageVerified(root,m,a,data);e!=nil{t.Fatal(e)}
 if e=os.WriteFile(filepath.Join(root,"releases",m.Version,"conflux"),[]byte("changed"),0755);e!=nil{t.Fatal(e)}
 if StageVerified(root,m,a,data)==nil{t.Fatal("accepted modified staged executable")}
 dest:=filepath.Join(dir,"install")
 if e=PrepareInstall(dest,a,data);e!=nil{t.Fatal(e)}
 if _,e=os.Stat(filepath.Join(dest,"conflux-updater"));e!=nil{t.Fatal(e)}
 if PrepareInstall(dest,a,data)==nil{t.Fatal("overwrote installation")}
 if e=os.WriteFile(filepath.Join(dir,a.Name),[]byte("bad"),0600);e!=nil{t.Fatal(e)}
 if _,_,_,e=LoadOffline(dir,pub);e==nil{t.Fatal("accepted altered package")}
}
func TestArchiveTraversal(t *testing.T){
 dir:=t.TempDir();pub,_:=signedOffline(t,dir,packageBytes(t,"../escape"))
 _,a,data,e:=LoadOffline(dir,pub);if e!=nil{t.Fatal(e)}
 dest:=filepath.Join(dir,"install")
 if PrepareInstall(dest,a,data)==nil{t.Fatal("accepted unexpected path")}
 if _,e=os.Stat(dest);!os.IsNotExist(e){t.Fatal("failed extraction left a destination")}
}

func TestMigrationMemberOptionalForLegacyStaging(t *testing.T) {
 dir:=t.TempDir()
 pub,_:=signedOffline(t,dir,packageBytes(t,"conflux-migrator"))
 m,a,data,e:=LoadOffline(dir,pub);if e!=nil{t.Fatal(e)}
 dest:=filepath.Join(dir,"install")
 if e=PrepareInstall(dest,a,data);e!=nil{t.Fatal(e)}
 info,e:=os.Stat(filepath.Join(dest,"conflux-migrator"));if e!=nil||info.Mode().Perm()!=0755{t.Fatal(info,e)}
 root:=t.TempDir();if e=os.Mkdir(filepath.Join(root,"releases"),0755);e!=nil{t.Fatal(e)}
 if e=StageVerified(root,m,a,data);e!=nil{t.Fatal(e)}
 if _,e=os.Stat(filepath.Join(root,"releases",m.Version,"conflux-migrator"));!os.IsNotExist(e){t.Fatal("legacy staging unexpectedly installed migrator")}
}

func TestModernStagingRequiresAndRechecksMigrator(t *testing.T){
 root:=t.TempDir();if e:=os.Mkdir(filepath.Join(root,"releases"),0755);e!=nil{t.Fatal(e)}
 m:=Manifest{Version:"v1.0.0",Schema:26,UpdateProtocol:1,MigrationProtocol:1,MinimumSourceSchema:3}
 for _,member:=range []string{"","conflux-migrator"}{
  data:=packageBytes(t,member);sum:=sha256.Sum256(data);a:=Asset{Size:int64(len(data)),SHA256:hex.EncodeToString(sum[:])}
  e:=StageVerified(root,m,a,data)
  if member=="" {if e==nil{t.Fatal("missing migrator accepted")};continue}
  if e!=nil{t.Fatal(e)}
  if e=os.WriteFile(filepath.Join(root,"releases",m.Version,"conflux-migrator"),[]byte("tampered"),0755);e!=nil{t.Fatal(e)}
  if StageVerified(root,m,a,data)==nil{t.Fatal("tampered staged migrator accepted")}
 }
}
