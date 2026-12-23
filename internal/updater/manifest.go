package updater

import (
 "crypto/ed25519"
 "crypto/sha256"
 "crypto/x509"
 "encoding/hex"
 "encoding/json"
 "encoding/pem"
 "errors"
 "fmt"
 "regexp"
 "runtime"
)

const UpdateProtocol = 1
const MigrationProtocol = 1
const legacySchema = 3

func validSchema(v int) bool { return v >= legacySchema && v <= 2147483647 }

const MaxPackage = 256 << 20
var versionPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$`)

type Asset struct {
 Name string `json:"name"`
 OS string `json:"os"`
 Arch string `json:"arch"`
 Size int64 `json:"size"`
 SHA256 string `json:"sha256"`
}
type Manifest struct {
 Format int `json:"format"`
 Version string `json:"version"`
 Schema int `json:"database_schema"`
 Channel string `json:"channel,omitempty"`
 UpdateProtocol int `json:"update_protocol,omitempty"`
 MigrationProtocol int `json:"migration_protocol,omitempty"`
 MinimumSourceSchema int `json:"minimum_source_schema,omitempty"`
 Assets []Asset `json:"assets"`
 Updater *UpdaterRelease `json:"updater,omitempty"`
 Supervisor *SupervisorRelease `json:"supervisor,omitempty"`
}

type SupervisorRelease struct {
 Version string `json:"version"`
 ReplacementProtocol int `json:"replacement_protocol"`
}

func signedManifest(raw,sig,publicPEM []byte)(Manifest,error){
 var m Manifest
 block, _ := pem.Decode(publicPEM)
 if block == nil { return m,errors.New("invalid public key PEM") }
 key, err := x509.ParsePKIXPublicKey(block.Bytes)
 if err != nil { return m,err }
 pub, ok := key.(ed25519.PublicKey)
 if !ok || !ed25519.Verify(pub,raw,sig) { return m,errors.New("invalid manifest signature") }
 if err := json.Unmarshal(raw,&m); err != nil { return m,err };return m,nil
}

func Verify(raw, sig, publicPEM []byte) (Manifest, Asset, error) {
 var a Asset
 m,err:=signedManifest(raw,sig,publicPEM);if err!=nil{return m,a,err}
 if !validProtocols(m){return m,a,errors.New("unsupported manifest")}
 a,err=coreCatalog(m)
 return m,a,err
}

// Catalog validation is also used by the planner before a newer updater
// capable of understanding the signed Core protocol has been installed.
func coreCatalog(m Manifest)(Asset,error){
 var a Asset
 if (m.Channel!=""&&m.Channel!="stable"&&m.Channel!="development") || m.Format != 1 || !validSchema(m.Schema) || len(m.Version)>80 || !versionPattern.MatchString(m.Version) { return a,errors.New("unsupported manifest") }
 found := false
 for _, item := range m.Assets {
  if item.OS != runtime.GOOS || item.Arch != runtime.GOARCH { continue }
  digest, err := hex.DecodeString(item.SHA256)
  if found || err != nil || len(digest)!=sha256.Size || item.Size<=0 || item.Size>MaxPackage || item.Name != fmt.Sprintf("conflux-%s-%s-%s.tar.gz",m.Version,item.OS,item.Arch) { return a,errors.New("invalid or duplicate asset") }
  a=item
  found=true
 }
 if !found { return a,errors.New("no compatible asset") }
 return a,nil
}

func validProtocols(m Manifest) bool {
 if m.UpdateProtocol==0 && m.MigrationProtocol==0 && m.MinimumSourceSchema==0 { return true }
 return m.UpdateProtocol==UpdateProtocol && m.MigrationProtocol==MigrationProtocol && validSchema(m.MinimumSourceSchema) && m.MinimumSourceSchema<=m.Schema
}

func compatible(m Manifest, source int) error {
 if !validSchema(source)||!validSchema(m.Schema)||!validProtocols(m)||source>m.Schema {return errors.New("incompatible database schema or update protocol")}
 if m.UpdateProtocol==0 && source!=m.Schema {return errors.New("legacy release cannot migrate a database")}
 if m.UpdateProtocol!=0 && source<m.MinimumSourceSchema {return errors.New("source schema below signed migration minimum")}
 return nil
}

func CheckPackage(a Asset, data []byte) error {
 sum := sha256.Sum256(data)
 if int64(len(data)) != a.Size || hex.EncodeToString(sum[:]) != a.SHA256 { return errors.New("package integrity mismatch") }
 return nil
}
