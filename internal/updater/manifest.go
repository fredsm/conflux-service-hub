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
 "github.com/fredsm/conflux-service-hub/internal/schema"
)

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
 Assets []Asset `json:"assets"`
}

func Verify(raw, sig, publicPEM []byte) (Manifest, Asset, error) {
 var m Manifest
 var a Asset
 block, _ := pem.Decode(publicPEM)
 if block == nil { return m,a,errors.New("invalid public key PEM") }
 key, err := x509.ParsePKIXPublicKey(block.Bytes)
 if err != nil { return m,a,err }
 pub, ok := key.(ed25519.PublicKey)
 if !ok || !ed25519.Verify(pub,raw,sig) { return m,a,errors.New("invalid manifest signature") }
 if err := json.Unmarshal(raw,&m); err != nil { return m,a,err }
 if (m.Channel!=""&&m.Channel!="stable"&&m.Channel!="development") || m.Format != 1 || !schema.Supported(m.Schema) || len(m.Version)>80 || !versionPattern.MatchString(m.Version) { return m,a,errors.New("unsupported manifest") }
 found := false
 for _, item := range m.Assets {
  if item.OS != runtime.GOOS || item.Arch != runtime.GOARCH { continue }
  digest, err := hex.DecodeString(item.SHA256)
  if found || err != nil || len(digest)!=sha256.Size || item.Size<=0 || item.Size>MaxPackage || item.Name != fmt.Sprintf("conflux-%s-%s-%s.tar.gz",m.Version,item.OS,item.Arch) { return m,a,errors.New("invalid or duplicate asset") }
  a=item
  found=true
 }
 if !found { return m,a,errors.New("no compatible asset") }
 return m,a,nil
}

func CheckPackage(a Asset, data []byte) error {
 sum := sha256.Sum256(data)
 if int64(len(data)) != a.Size || hex.EncodeToString(sum[:]) != a.SHA256 { return errors.New("package integrity mismatch") }
 return nil
}
