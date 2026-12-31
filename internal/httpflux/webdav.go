package httpflux

import (
 "context"
 "errors"
 "io"
 "net/http"
 "net/url"
 "strconv"
 "strings"
 "time"

 "github.com/fredsm/conflux-service-hub/internal/connectivity"
 "github.com/fredsm/conflux-service-hub/internal/runtime"
 "github.com/fredsm/conflux-service-hub/internal/security"
 "github.com/fredsm/conflux-service-hub/internal/store"
 "github.com/fredsm/conflux-service-hub/internal/storage"
 "github.com/fredsm/conflux-service-hub/internal/transfer"
)

type WebDAV struct { *FileService }

func NewWebDAV(id string,p runtime.PreparedFile,m *transfer.Manager)(*WebDAV,error){
 f,e:=NewFileService(id,p,m);if e!=nil{return nil,e};return &WebDAV{f},nil
}

func davName(prefix,p string)(string,error){
 if !connectivity.ValidDAVPath(p){return "",storage.ErrInvalidPath}
 base:=strings.TrimSuffix(prefix,"/")
 if p==base||p==base+"/"{return "",nil}
 if !strings.HasPrefix(p,base+"/"){return "",storage.ErrDenied}
 name:=strings.TrimSuffix(strings.TrimPrefix(p,base+"/"),"/")
 if name==""||!connectivity.ValidFileRelativePath(name){return "",storage.ErrInvalidPath}
 return name,nil
}
func davPath(prefix,name string,directory bool)string{
 p:=strings.TrimSuffix(prefix,"/")+"/"+name
 if directory&&!strings.HasSuffix(p,"/"){p+="/"}
 return p
}
func davHref(prefix,name string,directory bool)string{return (&url.URL{Path:davPath(prefix,name,directory)}).EscapedPath()}

func(d *WebDAV) admitDAV(ctx context.Context,method,name string)(transfer.Admission,error){
 lease,ok:=runtime.CoreHTTPLease(ctx);route,routed:=runtime.AdmittedRoute(ctx)
 p,principal:=security.FromContext(ctx);auth,admitted:=runtime.AdmittedFileHTTP(ctx)
 action:=connectivity.DAVAction(method)
 if !ok||!routed||!principal||!admitted||auth.RecheckPath==nil||lease.FluxID!=d.id||route.FluxID!=d.id||route.Action!="webdav"||action==""||p.Kind!=security.Client{return transfer.Admission{},storage.ErrDenied}
 pins:=d.p.Configuration
 return transfer.Admission{Actor:store.FileTransferActor{
  FluxID:lease.FluxID,FluxRevision:lease.Revision,ShareID:pins.ShareID,ShareRevision:pins.ShareRevision,
  StorageID:pins.StorageID,StorageRevision:pins.StorageRevision,ClientID:p.ID,CredentialKind:auth.CredentialKind,CredentialID:auth.CredentialID,Method:auth.Method,Protocol:"webdav",
 },Authorize:func(call context.Context,op storage.FileOperation)error{
  actual,ok:=runtime.CoreHTTPLease(call)
  if !ok||actual!=lease||!op.Valid(true){return storage.ErrDenied}
  permitted:=false
  switch method{
  case "GET","HEAD":permitted=op.Operation==connectivity.FileRead&&op.Name==name
  case "PROPFIND":
   permitted=op.Operation==connectivity.FileList&&op.Name==name||op.Operation==connectivity.FileStat&&(name==""||op.Name==name||strings.HasPrefix(op.Name,name+"/"))
  case "PUT":permitted=op.Name==name&&(op.Operation==connectivity.FileStat||op.Operation==connectivity.FileCreate||op.Operation==connectivity.FileOverwrite)
  case "DELETE":permitted=op.Name==name&&(op.Operation==connectivity.FileStat||op.Operation==connectivity.FileDelete||op.Operation==connectivity.FileRmdir)
  case "MKCOL":permitted=op.Name==name&&op.Operation==connectivity.FileMkdir
  case "MOVE":
   // The storage engine requires a separate create/mkdir at the target.
   permitted=op.Operation==connectivity.FileRename&&op.Name==name||op.Operation==connectivity.FileStat&&op.Name==name||op.Operation==connectivity.FileCreate||op.Operation==connectivity.FileMkdir
  }
  if !permitted{return storage.ErrDenied}
  if e:=auth.Recheck(call);e!=nil{return e}
  if op.Name!=name{
   if e:=auth.RecheckPath(call,davPath(route.PathPrefix,op.Name,false));e!=nil{return e}
  }
  if op.Destination!=""{return auth.RecheckPath(call,davPath(route.PathPrefix,op.Destination,false))}
  return nil
 }},nil
}

const davAllow="OPTIONS, GET, HEAD, PROPFIND, PUT, MKCOL, DELETE, MOVE"

func davError(w http.ResponseWriter,e error){
 code:=503
 switch{
 case errors.Is(e,storage.ErrDenied),errors.Is(e,store.ErrDenied):code=403
 case errors.Is(e,storage.ErrInvalidPath):code=400
 case errors.Is(e,storage.ErrNotFound),errors.Is(e,store.ErrNotFound):code=404
 case errors.Is(e,storage.ErrConflict),errors.Is(e,store.ErrConflict):code=409
 case errors.Is(e,storage.ErrLimit):code=507
 case errors.Is(e,storage.ErrBusy):code=429
 case errors.Is(e,storage.ErrUnsupported):code=501
 case errors.Is(e,io.ErrUnexpectedEOF):code=400
 case errors.Is(e,context.DeadlineExceeded):code=408
 }
 http.Error(w,http.StatusText(code),code)
}

func(d *WebDAV) ServeHTTP(w http.ResponseWriter,r *http.Request){
 w.Header().Set("Cache-Control","no-store")
 w.Header().Set("X-Content-Type-Options","nosniff")
 w.Header().Set("Content-Security-Policy","default-src 'none'; sandbox")
 route,ok:=runtime.AdmittedRoute(r.Context());bound,boundOK:=runtime.BoundHTTPPath(r.Context())
 if !ok||!boundOK||r.URL==nil||bound!=r.URL.Path||r.TLS==nil||!connectivity.CanonicalDAVURL(r.URL)||r.URL.RawQuery!=""||r.URL.ForceQuery||len(r.Header.Values("Content-Encoding"))!=0||len(r.Header.Values("Trailer"))!=0||len(r.Trailer)!=0||len(r.TransferEncoding)!=0{davError(w,storage.ErrDenied);return}
 name,e:=davName(route.PathPrefix,bound);if e!=nil{davError(w,e);return}
 a,e:=d.admitDAV(r.Context(),r.Method,name);if e!=nil{davError(w,e);return}
 ctx,cancel:=context.WithTimeout(r.Context(),time.Duration(d.p.Settings.MaxDurationSeconds)*time.Second);defer cancel()
 rc:=http.NewResponseController(w);idle:=time.Duration(d.p.Settings.IdleSeconds)*time.Second
 if rc.SetReadDeadline(nextDeadline(ctx,idle))!=nil||rc.SetWriteDeadline(nextDeadline(ctx,idle))!=nil{davError(w,storage.ErrUnavailable);return}
 defer func(){_ = rc.SetReadDeadline(time.Now().Add(idle));_ = rc.SetWriteDeadline(time.Time{})}()
 // Body reads use idle deadlines; metadata and commit are bounded by total duration.
 _ = rc.SetWriteDeadline(nextDeadline(ctx,time.Duration(d.p.Settings.MaxDurationSeconds)*time.Second))
 r=r.WithContext(ctx)
 bodyIdle:=idle
 if r.ProtoMajor==3&&r.ContentLength<=0{bodyIdle=min(idle,cdnHTTP3EmptyTimeout)}
 var rd io.Reader=deadlineReader{ctx,rc,r.Body,bodyIdle}
  
 if r.ProtoMajor==3{
  var valid bool
  rd,valid=http3FileReader(r,rd)
  if !valid{davError(w,storage.ErrInvalidPath);abortHTTP3Read(r);return}
 }
 // No locking/If state tokens, partial writes or ignored conditionals.
 for _,header:=range []string{"If","Lock-Token","If-Unmodified-Since","If-Modified-Since","Content-Range"}{
  if len(r.Header.Values(header))>0{http.Error(w,"Unsupported request condition",400);return}
 }
 if r.Method!="PUT"&&(len(r.Header.Values("If-Match"))>0||len(r.Header.Values("If-None-Match"))>0 && r.Method!="GET"&&r.Method!="HEAD"){http.Error(w,"Unsupported request condition",400);return}
 if r.Method!="GET"&&r.Method!="HEAD"&&len(r.Header.Values("Range"))>0{davError(w,storage.ErrInvalidPath);return}
 if r.Method!="MOVE"&&(len(r.Header.Values("Destination"))>0||len(r.Header.Values("Overwrite"))>0){davError(w,storage.ErrInvalidPath);return}
 if r.Method!="PUT"&&r.Method!="PROPFIND"&&!exactEmpty(r){davError(w,storage.ErrInvalidPath);return}
 if r.Method!="OPTIONS"&&r.Method!="PROPFIND"&&name==""{davError(w,storage.ErrDenied);return}
 switch r.Method{
 case "OPTIONS":
  // Do not advertise DAV compliance classes which require unsupported methods.
  w.Header().Set("Allow",davAllow);w.WriteHeader(200)
 case "GET","HEAD":
  if strings.HasSuffix(bound,"/"){davError(w,storage.ErrNotFound);return}
  d.davRead(w,r,a,name,rc,idle)
 case "PROPFIND":d.propfind(w,r,a,route.PathPrefix,name,rd)
 case "PUT":
  if strings.HasSuffix(bound,"/"){davError(w,storage.ErrInvalidPath);return}
  d.davPut(w,r,a,name,rd)
 case "MKCOL":
  if e=d.manager.Mutate(ctx,a,storage.FileOperation{Operation:connectivity.FileMkdir,Name:name});e!=nil{davError(w,e);return};w.WriteHeader(201)
 case "DELETE":
  entry,e:=d.manager.Stat(ctx,a,name);if e!=nil{davError(w,e);return}
  op:=connectivity.FileDelete
  if entry.Directory{op=connectivity.FileRmdir}else if strings.HasSuffix(bound,"/"){davError(w,storage.ErrNotFound);return}
  if e=d.manager.Mutate(ctx,a,storage.FileOperation{Operation:op,Name:name});e!=nil{davError(w,e);return};w.WriteHeader(204)
 case "MOVE":
  target,e:=davDestination(r,route.PathPrefix);if e!=nil{davError(w,e);return}
  if target==name||target==""{davError(w,storage.ErrConflict);return}
  entry,e:=d.manager.Stat(ctx,a,name);if e!=nil{davError(w,e);return}
  if !entry.Directory&&strings.HasSuffix(bound,"/"){davError(w,storage.ErrNotFound);return}
  auth,_:=runtime.AdmittedFileHTTP(ctx)
  if e=auth.RecheckPath(ctx,davPath(route.PathPrefix,target,entry.Directory));e!=nil{davError(w,e);return}
  oldGuard:=a.Authorize
  a.Authorize=func(call context.Context,op storage.FileOperation)error{
   if op.Operation==connectivity.FileRename&&(op.Name!=name||op.Destination!=target)|| (op.Operation==connectivity.FileCreate||op.Operation==connectivity.FileMkdir)&&op.Name!=target{return storage.ErrDenied}
   return oldGuard(call,op)
  }
  if e=d.manager.Mutate(ctx,a,storage.FileOperation{Operation:connectivity.FileRename,Name:name,Destination:target});e!=nil{davError(w,e);return};w.WriteHeader(201)
 default:w.Header().Set("Allow",davAllow);w.WriteHeader(405)
 }
}

func davDestination(r *http.Request,prefix string)(string,error){
 raw,e:=singleHeader(r,"Destination");if e!=nil||raw==""||len(raw)>4096{return "",storage.ErrInvalidPath}
 overwrite,e:=singleHeader(r,"Overwrite");if e!=nil||overwrite!=""&&overwrite!="F"&&overwrite!="T"{return "",storage.ErrInvalidPath}
 u,e:=url.Parse(raw);if e!=nil||u.RawQuery!=""||u.ForceQuery||!connectivity.CanonicalDAVURL(u){return "",storage.ErrInvalidPath}
 if u.IsAbs(){if u.Scheme!="https"||!strings.EqualFold(u.Host,r.Host){return "",storage.ErrDenied};if raw!=u.Scheme+"://"+u.Host+u.EscapedPath(){return "",storage.ErrInvalidPath}}else if u.Host!=""||raw!=u.EscapedPath(){return "",storage.ErrDenied}
 // All MOVE operations are no-replace even with omitted Overwrite (or T).
 return davName(prefix,u.Path)
}

func davETag(m storage.Metadata)string{return "W/"+strconv.Quote(m.Version)}

func(d *WebDAV) davRead(w http.ResponseWriter,r *http.Request,a transfer.Admission,name string,rc *http.ResponseController,idle time.Duration){
 raw,e:=singleHeader(r,"Range");if e!=nil{davError(w,e);return}
 if r.Header.Get("If-Range")!=""{raw=""}
 none,e:=singleHeader(r,"If-None-Match");if e!=nil{davError(w,e);return}
 sent:=false;rangeError:=false
 _,e=d.manager.StreamFile(r.Context(),a,name,func(m storage.Metadata)(int64,int64,io.Writer,error){
  tag:=davETag(m);w.Header().Set("ETag",tag);w.Header().Set("Last-Modified",m.Modified.UTC().Format(http.TimeFormat))
  if none=="*"||none==tag||none==strings.TrimPrefix(tag,"W/"){w.WriteHeader(304);sent=true;return 0,0,nil,nil}
  if none!=""&&(!strings.HasPrefix(none,"\"")&&!strings.HasPrefix(none,"W/\"")||strings.Contains(none,",")){return 0,0,nil,storage.ErrInvalidPath}
  offset,length,e:=fileRange(raw,m.Size)
  if e!=nil{w.Header().Set("Content-Range","bytes */"+strconv.FormatInt(m.Size,10));w.WriteHeader(416);sent=true;rangeError=true;return 0,0,nil,e}
  w.Header().Set("Content-Type","application/octet-stream")
  w.Header().Set("Content-Disposition","attachment")
  w.Header().Set("Accept-Ranges","bytes");w.Header().Set("Content-Length",strconv.FormatInt(length,10))
  code:=200;if raw!=""{code=206;w.Header().Set("Content-Range","bytes "+strconv.FormatInt(offset,10)+"-"+strconv.FormatInt(offset+length-1,10)+"/"+strconv.FormatInt(m.Size,10))}
  _ = rc.SetWriteDeadline(nextDeadline(r.Context(),idle));w.WriteHeader(code);sent=true
  if r.Method=="HEAD"{return offset,length,nil,nil};return offset,length,deadlineWriter{r.Context(),rc,w,idle},nil
 })
 if e!=nil{if !sent{davError(w,e)}else if !rangeError{panic(http.ErrAbortHandler)}}
}

func(d *WebDAV) davPut(w http.ResponseWriter,r *http.Request,a transfer.Admission,name string,rd io.Reader){
 ctx:=r.Context()
 if r.ContentLength<0{w.WriteHeader(411);return}
 if r.ContentLength>d.p.Settings.MaxFileBytes{w.WriteHeader(413);return}
 match,e:=singleHeader(r,"If-Match");if e!=nil{davError(w,e);return}
 none,e:=singleHeader(r,"If-None-Match");if e!=nil||none!=""&&none!="*"||match!=""&&none!=""{davError(w,storage.ErrInvalidPath);return}
 // Storage version is weak, so only the standard existence precondition
 // is accepted for If-Match; the internal observed version fences publication.
 if match!=""&&match!="*"{w.WriteHeader(412);return}
 options:=transfer.UploadOptions{Name:name,ExpectedBytes:r.ContentLength}
 entry,e:=d.manager.Stat(ctx,a,name)
 switch{
 case e==nil:
  if none=="*"{w.WriteHeader(412);return}
  if entry.Directory{davError(w,storage.ErrConflict);return}
  options.Overwrite=true;options.ExpectedVersion=entry.Metadata.Version
 case errors.Is(e,storage.ErrNotFound),errors.Is(e,store.ErrNotFound):
  if match=="*"{w.WriteHeader(412);return}
 default:davError(w,e);return
 }
 u,e:=d.manager.StartUpload(ctx,a,options);if e!=nil{davError(w,e);return}
 done:=false;defer func(){if !done{cleanup,cancel:=context.WithTimeout(context.WithoutCancel(ctx),5*time.Second);defer cancel();_ = d.manager.Cancel(cleanup,a,u.ID)}}()
 for offset:=int64(0);offset<r.ContentLength;{
  n:=min(r.ContentLength-offset,transfer.MaxChunkBytes)
  if _,e=d.manager.Append(ctx,a,u.ID,offset,n,rd);e!=nil{davError(w,e);return};offset+=n
 }
 _,e=d.manager.Commit(ctx,a,u.ID);if e!=nil{davError(w,e);return}
 done=true;code:=201;if options.Overwrite{code=204};w.WriteHeader(code)
}
