package httpflux

import (
 "bytes"
 "encoding/xml"
 "io"
 "net/http"
 "path"
 "strconv"
 "strings"

 "github.com/fredsm/conflux-service-hub/internal/storage"
 "github.com/fredsm/conflux-service-hub/internal/transfer"
)

const davNS="DAV:"
const maxDAVEntries=256
const maxDAVXML=16<<10
var liveDAVProperties=[]string{"displayname","resourcetype","getcontentlength","getlastmodified","getetag","getcontenttype","supportedlock","lockdiscovery"}
type davProperties struct{names []xml.Name; mode string}

func allDAVProperties(mode string)davProperties{
 p:=davProperties{mode:mode}
 for _,name:=range liveDAVProperties{p.names=append(p.names,xml.Name{Space:davNS,Local:name})}
 return p
}

// Only a small finite XML grammar; never resolve entities/DTDs, don't accept
// arbitrary nested content, mixed text or unbounded properties.
func parseDAVProperties(body []byte)(davProperties,error){
 if len(bytes.TrimSpace(body))==0{return allDAVProperties("allprop"),nil}
 dec:=xml.NewDecoder(bytes.NewReader(body))
 var stack []xml.Name;var p davProperties;rootSeen:=false;closed:=false;seen:=map[xml.Name]bool{}
 for{
  tok,e:=dec.Token();if e==io.EOF{break};if e!=nil{return p,storage.ErrInvalidPath}
  switch t:=tok.(type){
  case xml.ProcInst:if t.Target!="xml"||rootSeen{return p,storage.ErrInvalidPath}
  case xml.CharData:if len(bytes.TrimSpace(t))!=0{return p,storage.ErrInvalidPath}
  case xml.Comment:
  case xml.StartElement:
   if closed{return p,storage.ErrInvalidPath}
   for _,a:=range t.Attr{if a.Name.Space!="xmlns"&&!(a.Name.Space==""&&a.Name.Local=="xmlns"){return p,storage.ErrInvalidPath}}
   switch len(stack){
   case 0:
    if rootSeen||t.Name!=(xml.Name{Space:davNS,Local:"propfind"}){return p,storage.ErrInvalidPath};rootSeen=true
   case 1:
    if t.Name.Space!=davNS||p.mode!=""||t.Name.Local!="allprop"&&t.Name.Local!="prop"&&t.Name.Local!="propname"{return p,storage.ErrInvalidPath}
    p.mode=t.Name.Local
   case 2:
    if p.mode!="prop"||len(p.names)>=32||t.Name.Space==""||len(t.Name.Local)>128||len(t.Name.Space)>256||seen[t.Name]{return p,storage.ErrInvalidPath}
    seen[t.Name]=true;p.names=append(p.names,t.Name)
   default:return p,storage.ErrInvalidPath
   }
   stack=append(stack,t.Name)
  case xml.EndElement:
   if len(stack)==0||stack[len(stack)-1]!=t.Name{return p,storage.ErrInvalidPath}
   stack=stack[:len(stack)-1];if len(stack)==0{closed=true}
  default:return p,storage.ErrInvalidPath
  }
 }
 if !closed||p.mode==""||p.mode=="prop"&&len(p.names)==0{return p,storage.ErrInvalidPath}
 if p.mode!="prop"{return allDAVProperties(p.mode),nil}
 return p,nil
}

func(d *WebDAV) propfind(w http.ResponseWriter,r *http.Request,a transfer.Admission,prefix,name string,rd io.Reader){
 depth,e:=singleHeader(r,"Depth");if e!=nil{davError(w,e);return}
 if depth!="0"&&depth!="1"{http.Error(w,"Finite Depth 0 or 1 required",403);return}
 if r.ContentLength<0||r.ContentLength>maxDAVXML{w.WriteHeader(413);return}
 body,e:=io.ReadAll(io.LimitReader(rd,r.ContentLength));if e!=nil||int64(len(body))!=r.ContentLength{davError(w,io.ErrUnexpectedEOF);return}
 props,e:=parseDAVProperties(body);if e!=nil{davError(w,e);return}
 ctx:=r.Context();entry,e:=d.manager.Stat(ctx,a,name);if e!=nil{davError(w,e);return}
 if !entry.Directory&&strings.HasSuffix(r.URL.Path,"/"){davError(w,storage.ErrNotFound);return}
 entry.Name=name;entries:=[]storage.DirectoryEntry{entry}
 if entry.Directory&&depth=="1"{
  cursor:=""
  for{
   page,e:=d.manager.List(ctx,a,name,cursor,min(storage.MaxDirectoryPage,maxDAVEntries-len(entries)+1));if e!=nil{davError(w,e);return}
   for _,child:=range page.Entries{
    if name!=""{child.Name=name+"/"+child.Name};entries=append(entries,child)
    if len(entries)>maxDAVEntries{davError(w,storage.ErrLimit);return}
   }
   if page.NextCursor==""{break}
   if page.NextCursor==cursor{davError(w,storage.ErrConflict);return};cursor=page.NextCursor
  }
 }
 // Buffer a bounded multistatus before sending headers; never return a
 // successful partial listing if a page or XML encoding fails.
 var buf bytes.Buffer
 buf.WriteString(xml.Header)
 enc:=xml.NewEncoder(&buf)
 if e=writeDAVMulti(enc,prefix,entries,props);e!=nil||enc.Flush()!=nil||buf.Len()>8<<20{davError(w,storage.ErrLimit);return}
 w.Header().Set("Content-Type","application/xml; charset=utf-8")
 w.Header().Set("Content-Length",strconv.Itoa(buf.Len()))
 w.WriteHeader(207);_,_=w.Write(buf.Bytes())
}

func davElement(local string)xml.StartElement{return xml.StartElement{Name:xml.Name{Space:davNS,Local:local}}}
func davStart(e *xml.Encoder,local string)error{return e.EncodeToken(davElement(local))}
func davEnd(e *xml.Encoder,local string)error{return e.EncodeToken(davElement(local).End())}
func davText(e *xml.Encoder,local,value string)error{return e.EncodeElement(value,davElement(local))}
func isLive(name xml.Name)bool{
 if name.Space!=davNS{return false};for _,key:=range liveDAVProperties{if key==name.Local{return true}};return false
}
func writeDAVMulti(e *xml.Encoder,prefix string,entries []storage.DirectoryEntry,props davProperties)error{
 if err:=davStart(e,"multistatus");err!=nil{return err}
 for _,entry:=range entries{
  if err:=davStart(e,"response");err!=nil{return err}
  if err:=davText(e,"href",davHref(prefix,entry.Name,entry.Directory));err!=nil{return err}
  for _,exists:=range []bool{true,false}{
   count:=0;for _,n:=range props.names{if isLive(n)==exists{count++}}
   if count==0{continue}
   if err:=davStart(e,"propstat");err!=nil{return err};if err:=davStart(e,"prop");err!=nil{return err}
   for _,n:=range props.names{
    if isLive(n)!=exists{continue}
    start:=xml.StartElement{Name:n}
    if err:=e.EncodeToken(start);err!=nil{return err}
    if exists&&props.mode!="propname"{
     var value string
     switch n.Local{
     case "displayname":value=path.Base(entry.Name);if entry.Name==""{value="/"}
     case "resourcetype":if entry.Directory{if err:=davStart(e,"collection");err!=nil{return err};if err:=davEnd(e,"collection");err!=nil{return err}}
     case "getcontentlength":if !entry.Directory{value=strconv.FormatInt(entry.Metadata.Size,10)}
     case "getlastmodified":value=entry.Metadata.Modified.UTC().Format(http.TimeFormat)
     case "getetag":value=davETag(entry.Metadata)
     case "getcontenttype":if !entry.Directory{value="application/octet-stream"}
     }
     if value!=""{if err:=e.EncodeToken(xml.CharData(value));err!=nil{return err}}
    }
    if err:=e.EncodeToken(start.End());err!=nil{return err}
   }
   if err:=davEnd(e,"prop");err!=nil{return err}
   status:="HTTP/1.1 404 Not Found";if exists{status="HTTP/1.1 200 OK"}
   if err:=davText(e,"status",status);err!=nil{return err}
   if err:=davEnd(e,"propstat");err!=nil{return err}
  }
  if err:=davEnd(e,"response");err!=nil{return err}
 }
 return davEnd(e,"multistatus")
}
