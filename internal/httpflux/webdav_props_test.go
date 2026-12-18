package httpflux
import (
 "encoding/xml"
 "bytes"
 "strings"
 "testing"
 "github.com/fredsm/conflux-service-hub/internal/storage"
)
func TestDAVPropertyGrammar(t *testing.T){
 for _,raw:=range []string{"",`<propfind xmlns="DAV:"><allprop/></propfind>`,`<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>`,`<D:propfind xmlns:D="DAV:" xmlns:X="urn:test"><D:prop><X:missing/><D:getetag/></D:prop></D:propfind>`}{
  p,e:=parseDAVProperties([]byte(raw));if e!=nil{t.Fatalf("%s %v",raw,e)}
  var b bytes.Buffer;enc:=xml.NewEncoder(&b)
  if e=writeDAVMulti(enc,"/dav",[]storage.DirectoryEntry{{Name:"a & b"}},p);e!=nil||enc.Flush()!=nil{t.Fatal(e)}
  if !strings.Contains(b.String(),"/dav/a%20&amp;%20b"){t.Fatal(b.String())}
  var v struct{XMLName xml.Name};if e=xml.Unmarshal(b.Bytes(),&v);e!=nil||v.XMLName.Space!="DAV:"{t.Fatal(e)}
 }
 for _,raw:=range []string{`<!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]><propfind xmlns="DAV:"><allprop/></propfind>`,`<propfind xmlns="DAV:"><allprop/><propname/></propfind>`,`<propfind xmlns="DAV:"><prop><getetag><x/></getetag></prop></propfind>`,`<propfind xmlns="DAV:"><prop><getetag/><getetag/></prop></propfind>`}{
  if _,e:=parseDAVProperties([]byte(raw));e==nil{t.Fatalf("accepted %s",raw)}
 }
}
