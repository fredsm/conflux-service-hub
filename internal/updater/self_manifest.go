package updater

import (
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "runtime"
 "strings"
)

const ReplacementProtocol=1
// Set independently of the Core build version by the signed release builder.
var BuildVersion="development"

type UpdaterRelease struct {
 Version string `json:"version"`
 ReplacementProtocol int `json:"replacement_protocol"`
 Assets []Asset `json:"assets"`
}
type UpdaterBuildInfo struct{
 Version string `json:"version"`
 ReplacementProtocol int `json:"replacement_protocol"`
 UpdateProtocol int `json:"update_protocol"`
 MigrationProtocol int `json:"migration_protocol"`
}
func BuildInfo()UpdaterBuildInfo{return UpdaterBuildInfo{BuildVersion,ReplacementProtocol,UpdateProtocol,MigrationProtocol}}

func stableVersion(v string)bool{return len(v)<=80&&versionPattern.MatchString(v)&&!strings.Contains(v,"-")&&checkUpgrade("v0.0.0",v)==nil}

// VerifyUpdater deliberately does not require the newer Core migration
// protocol to be understood by the installed updater or supervisor.
func VerifyUpdater(raw,sig,key []byte)(Manifest,Asset,error){
 var a Asset
 m,e:=signedManifest(raw,sig,key);if e!=nil{return m,a,e}
 if m.Format!=1||!stableVersion(m.Version)||(m.Channel!=""&&m.Channel!="stable")||m.Updater==nil||!stableVersion(m.Updater.Version)||m.Updater.ReplacementProtocol!=ReplacementProtocol{return m,a,errors.New("unsupported signed updater release")}
 found:=false
 for _,item:=range m.Updater.Assets{
  if item.OS!=runtime.GOOS||item.Arch!=runtime.GOARCH{continue}
  digest,e:=hex.DecodeString(item.SHA256)
  if found||e!=nil||len(digest)!=sha256.Size||item.Size<=0||item.Size>MaxPackage||item.Name!=fmt.Sprintf("conflux-updater-%s-%s-%s",m.Updater.Version,item.OS,item.Arch){return m,a,errors.New("invalid or duplicate updater asset")}
  a=item;found=true
 }
 if !found{return m,a,errors.New("no compatible updater asset")}
 return m,a,nil
}
