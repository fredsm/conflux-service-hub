package httpflux

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/storage"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/transfer"
)

type FileService struct {
	id string
	p runtime.PreparedFile
	manager *transfer.Manager
}
func NewFileService(id string,p runtime.PreparedFile,m *transfer.Manager)(*FileService,error){
	if !connectivity.ValidID(id)||m==nil{return nil,storage.ErrDenied}
	return &FileService{id:id,p:p,manager:m},nil
}
func(f *FileService) Start(ctx context.Context)error{return ctx.Err()}
func(f *FileService) Stop(ctx context.Context)error{return ctx.Err()}
func(f *FileService) ManagesHTTPBodyLimits()bool{return true}

func fileJSON(w http.ResponseWriter,status int,v any){
	w.Header().Set("Content-Type","application/json")
	w.WriteHeader(status);_ = json.NewEncoder(w).Encode(v)
}
func fileError(w http.ResponseWriter,e error){
	code,status:="unavailable",503
	switch{
	case errors.Is(e,storage.ErrDenied),errors.Is(e,store.ErrDenied):code,status="permission_denied",403
	case errors.Is(e,storage.ErrInvalidPath):code,status="invalid_request",400
	case errors.Is(e,storage.ErrNotFound),errors.Is(e,store.ErrNotFound):code,status="not_found",404
	case errors.Is(e,storage.ErrConflict),errors.Is(e,store.ErrConflict):code,status="conflict",409
	case errors.Is(e,storage.ErrLimit):code,status="transfer_limit",413
	case errors.Is(e,storage.ErrBusy):code,status="busy",429
	case errors.Is(e,storage.ErrUnsupported):code,status="unsupported",501
	case errors.Is(e,storage.ErrPublicationUncertain):code,status="reconciliation_required",503
	case errors.Is(e,context.DeadlineExceeded):code,status="timeout",408
	case errors.Is(e,io.ErrUnexpectedEOF):code,status="incomplete_body",400
	}
	fileJSON(w,status,map[string]any{"error":map[string]string{"code":code}})
}
func fileStatus(w http.ResponseWriter,status int,u transfer.Status){
	fileJSON(w,status,map[string]any{"id":u.ID,"state":u.State,"expected_bytes":u.ExpectedBytes,"received_bytes":u.ReceivedBytes,"expires_at":u.ExpiresAt})
}

func(f *FileService) admission(ctx context.Context,action string)(transfer.Admission,error){
	lease,ok:=runtime.CoreHTTPLease(ctx);route,routed:=runtime.AdmittedRoute(ctx)
	p,principal:=security.FromContext(ctx);auth,admitted:=runtime.AdmittedFileHTTP(ctx)
	if !ok||!routed||!principal||!admitted||lease.FluxID!=f.id||route.FluxID!=f.id||route.Action!=action||p.Kind!=security.Client{return transfer.Admission{},storage.ErrDenied}
	pins:=f.p.Configuration
	return transfer.Admission{Actor:store.FileTransferActor{
		FluxID:lease.FluxID,FluxRevision:lease.Revision,ShareID:pins.ShareID,ShareRevision:pins.ShareRevision,
		StorageID:pins.StorageID,StorageRevision:pins.StorageRevision,ClientID:p.ID,CredentialKind:auth.CredentialKind,CredentialID:auth.CredentialID,Method:auth.Method,Protocol:"https",
	},Authorize:func(call context.Context,op storage.FileOperation)error{
		actual,ok:=runtime.CoreHTTPLease(call)
		if !ok||actual!=lease||!op.Valid(true)||connectivity.FileMutation(op.Operation)!=(action=="write"){return storage.ErrDenied}
		return auth.Recheck(call)
	}},nil
}

func fileQuery(r *http.Request,allowed ...string)(url.Values,error){
	if len(r.URL.RawQuery)>4096{return nil,storage.ErrInvalidPath}
	q,e:=url.ParseQuery(r.URL.RawQuery);if e!=nil{return nil,storage.ErrInvalidPath}
	for k,v:=range q{
		valid:=false;for _,a:=range allowed{if a==k{valid=true;break}}
		if !valid||len(v)!=1{return nil,storage.ErrInvalidPath}
	}
	return q,nil
}
func singleHeader(r *http.Request,key string)(string,error){
	v:=r.Header.Values(key);if len(v)>1{return "",storage.ErrInvalidPath}
	if len(v)==0{return "",nil};return v[0],nil
}
func exactEmpty(r *http.Request)bool{return r.ContentLength==0&&len(r.TransferEncoding)==0&&len(r.Trailer)==0}
func fileDecimal(s string)(int64,error){
	n,e:=strconv.ParseInt(s,10,64);if e!=nil||n<0||strconv.FormatInt(n,10)!=s{return 0,storage.ErrInvalidPath};return n,nil
}
func validSessionID(s string)bool{
	if len(s)!=32||s!=strings.ToLower(s){return false};_,e:=hex.DecodeString(s);return e==nil
}

type deadlineReader struct{ctx context.Context;rc *http.ResponseController;reader io.Reader;idle time.Duration}
func(d deadlineReader) Read(p []byte)(int,error){
	if e:=d.ctx.Err();e!=nil{return 0,e}
	if e:=d.rc.SetReadDeadline(nextDeadline(d.ctx,d.idle));e!=nil{return 0,storage.ErrUnavailable}
	n,e:=d.reader.Read(p);if e!=nil&&errors.Is(e,context.DeadlineExceeded){return n,context.DeadlineExceeded};return n,e
}
type deadlineWriter struct{ctx context.Context;rc *http.ResponseController;writer io.Writer;idle time.Duration}
func(d deadlineWriter) Write(p []byte)(int,error){
	if e:=d.ctx.Err();e!=nil{return 0,e}
	if e:=d.rc.SetWriteDeadline(nextDeadline(d.ctx,d.idle));e!=nil{return 0,storage.ErrUnavailable}
	return d.writer.Write(p)
}

// Strict fixed-length JSON and raw bodies. No content encodings, chunked
// framing or trailers are accepted at this adapter boundary.
func fileJSONBody(r *http.Request,rd io.Reader,fields map[string]any)error{
	if r.ContentLength<2||r.ContentLength>16<<10||len(r.TransferEncoding)!=0||len(r.Trailer)!=0{return storage.ErrInvalidPath}
	ct,e:=singleHeader(r,"Content-Type");if e!=nil{return e}
	mt,_,e:=mime.ParseMediaType(ct);if e!=nil||mt!="application/json"{return storage.ErrInvalidPath}
	dec:=json.NewDecoder(io.LimitReader(rd,r.ContentLength))
	if t,e:=dec.Token();e!=nil||t!=json.Delim('{'){return storage.ErrInvalidPath}
	seen:=map[string]bool{}
	for dec.More(){
		t,e:=dec.Token();k,ok:=t.(string);if e!=nil||!ok||seen[k]||fields[k]==nil{return storage.ErrInvalidPath}
		seen[k]=true
		var raw json.RawMessage;if dec.Decode(&raw)!=nil||string(raw)=="null"||json.Unmarshal(raw,fields[k])!=nil{return storage.ErrInvalidPath}
	}
	if t,e:=dec.Token();e!=nil||t!=json.Delim('}'){return storage.ErrInvalidPath}
	if dec.Decode(new(any))!=io.EOF{return storage.ErrInvalidPath}
	return nil
}
func fileDigest(s string)([]byte,error){
	if s==""{return nil,nil};b,e:=hex.DecodeString(s)
	if e!=nil||len(b)!=32{return nil,storage.ErrInvalidPath};return b,nil
}

func(f *FileService) ServeHTTP(w http.ResponseWriter,r *http.Request){
	w.Header().Set("Cache-Control","no-store")
	w.Header().Set("X-Content-Type-Options","nosniff")
	w.Header().Set("Content-Security-Policy","default-src 'none'; sandbox")
	route,ok:=runtime.AdmittedRoute(r.Context());bound,boundOK:=runtime.BoundHTTPPath(r.Context())
	if !ok||!boundOK||r.URL==nil||bound!=r.URL.Path||r.TLS==nil||r.URL.RawPath!=""||len(r.Header.Values("Content-Encoding"))!=0||len(r.Header.Values("Trailer"))!=0||len(r.Trailer)!=0||len(r.TransferEncoding)!=0{fileError(w,storage.ErrDenied);return}
	base:=strings.TrimSuffix(route.PathPrefix,"/")
	if !strings.HasPrefix(bound,base+"/"){fileError(w,storage.ErrNotFound);return}
	endpoint:=strings.TrimPrefix(bound,base+"/")
	action:="write";if r.Method=="GET"||r.Method=="HEAD"{action="read"}
	a,e:=f.admission(r.Context(),action);if e!=nil{fileError(w,e);return}
	ctx,cancel:=context.WithTimeout(r.Context(),time.Duration(f.p.Settings.MaxDurationSeconds)*time.Second);defer cancel()
	rc:=http.NewResponseController(w);idle:=time.Duration(f.p.Settings.IdleSeconds)*time.Second
	// Override the listener's generic 30-second total deadlines only here.
	if rc.SetReadDeadline(nextDeadline(ctx,idle))!=nil||rc.SetWriteDeadline(nextDeadline(ctx,idle))!=nil{fileError(w,storage.ErrUnavailable);return}
	defer func(){_ = rc.SetReadDeadline(time.Now().Add(idle));_ = rc.SetWriteDeadline(time.Time{})}()
	bodyIdle:=idle
 if r.ProtoMajor==3&&r.ContentLength<=0{bodyIdle=min(idle,cdnHTTP3EmptyTimeout)}
 var rd io.Reader=deadlineReader{ctx,rc,r.Body,bodyIdle}
 r=r.WithContext(ctx) 
 if r.ProtoMajor==3{
  var valid bool
  rd,valid=http3FileReader(r,rd)
  if !valid{fileError(w,storage.ErrInvalidPath);abortHTTP3Read(r);return}
 }
	// Avoid letting an active request exceed the response write deadline
	// while streaming upload data into disk. Refresh at each response.
	f.serve(w,r.WithContext(ctx),a,endpoint,rd,rc,idle)
}
func(f *FileService) serve(w http.ResponseWriter,r *http.Request,a transfer.Admission,endpoint string,rd io.Reader,rc *http.ResponseController,idle time.Duration){
	ctx:=r.Context()
	// Metadata operations and upload completion can take longer than one
	// network idle interval; only actual body I/O is subject to idle.
	_ = rc.SetWriteDeadline(nextDeadline(ctx,time.Duration(f.p.Settings.MaxDurationSeconds)*time.Second))
	fail:=func(e error){_ = rc.SetWriteDeadline(nextDeadline(ctx,idle));fileError(w,e)}
	if endpoint=="object"&&(r.Method=="GET"||r.Method=="HEAD"){
		q,e:=fileQuery(r,"name");if e!=nil||!exactEmpty(r)||q.Get("name")==""{fail(storage.ErrInvalidPath);return}
		f.readObject(w,r,a,q.Get("name"),rc,idle);return
	}
	if (endpoint=="stat"||endpoint=="list")&&r.Method=="GET"{
		q,e:=fileQuery(r,"name","cursor","limit");if e!=nil||!exactEmpty(r){fail(storage.ErrInvalidPath);return}
		if endpoint=="stat"{
			if q.Has("cursor")||q.Has("limit"){fail(storage.ErrInvalidPath);return}
			entry,e:=f.manager.Stat(ctx,a,q.Get("name"));if e!=nil{fail(e);return};fileJSON(w,200,fileEntry(entry));return
		}
		limit:=int64(64)
		if q.Has("limit"){limit,e=fileDecimal(q.Get("limit"));if e!=nil||limit<1||limit>storage.MaxDirectoryPage{fail(storage.ErrInvalidPath);return}}
		page,e:=f.manager.List(ctx,a,q.Get("name"),q.Get("cursor"),int(limit));if e!=nil{fail(e);return}
		entries:=make([]any,0,len(page.Entries));for _,entry:=range page.Entries{entries=append(entries,fileEntry(entry))}
		fileJSON(w,200,map[string]any{"entries":entries,"next_cursor":page.NextCursor});return
	}
	if endpoint=="object"&&r.Method=="PUT"{
		if len(r.Header.Values("If-Match"))!=0||len(r.Header.Values("If-None-Match"))!=0||len(r.Header.Values("If-Unmodified-Since"))!=0{fail(storage.ErrInvalidPath);return}
		q,e:=fileQuery(r,"name");if e!=nil||q.Get("name")==""||r.ContentLength<0||r.ContentLength>f.p.Settings.MaxFileBytes{fail(storage.ErrInvalidPath);return}
		version,e:=singleHeader(r,"File-Version");if e!=nil{fail(e);return}
		digest,e:=singleHeader(r,"Upload-SHA256");if e!=nil{fail(e);return};sha,e:=fileDigest(digest);if e!=nil{fail(e);return}
		u,e:=f.manager.StartUpload(ctx,a,transfer.UploadOptions{Name:q.Get("name"),ExpectedBytes:r.ContentLength,ExpectedSHA256:sha,Overwrite:version!="",ExpectedVersion:version})
		if e!=nil{fail(e);return}
		// One-shot PUT is intentionally not a resume API. On failure
		// cancel if still admitted; a revoked/ambiguous session is retained.
		done:=false;defer func(){if !done{cleanup,cancel:=context.WithTimeout(context.WithoutCancel(ctx),5*time.Second);defer cancel();_ = f.manager.Cancel(cleanup,a,u.ID)}}()
		for offset:=int64(0);offset<r.ContentLength;{
			n:=min(r.ContentLength-offset,transfer.MaxChunkBytes)
			if _,e=f.manager.Append(ctx,a,u.ID,offset,n,rd);e!=nil{fail(e);return};offset+=n
		}
		result,e:=f.manager.Commit(ctx,a,u.ID);if e!=nil{fail(e);return}
		done=true;code:=201;if version!=""{code=200};fileJSON(w,code,uploadResult(result));return
	}
	if _,e:=fileQuery(r);e!=nil{fail(e);return}
	if endpoint=="uploads"&&r.Method=="POST"{
		var name,version,digest string;var size int64=-1
		e:=fileJSONBody(r,rd,map[string]any{"name":&name,"expected_bytes":&size,"expected_version":&version,"sha256":&digest})
		if e!=nil||name==""||size<0{fail(storage.ErrInvalidPath);return}
		sha,e:=fileDigest(digest);if e!=nil{fail(e);return}
		u,e:=f.manager.StartUpload(ctx,a,transfer.UploadOptions{Name:name,ExpectedBytes:size,ExpectedSHA256:sha,Overwrite:version!="",ExpectedVersion:version})
		if e!=nil{fail(e);return};fileStatus(w,201,u);return
	}
	if endpoint=="mutate"&&r.Method=="POST"{
		var op storage.FileOperation
		e:=fileJSONBody(r,rd,map[string]any{"operation":&op.Operation,"name":&op.Name,"destination":&op.Destination})
		if e!=nil||!op.Valid(true){fail(storage.ErrInvalidPath);return}
		switch op.Operation{case connectivity.FileMkdir,connectivity.FileRename,connectivity.FileDelete,connectivity.FileRmdir:default:fail(storage.ErrUnsupported);return}
		if e=f.manager.Mutate(ctx,a,op);e!=nil{fail(e);return};w.WriteHeader(204);return
	}
	parts:=strings.Split(endpoint,"/")
	if len(parts)==3&&parts[0]=="uploads"&&validSessionID(parts[1]){
		id:=parts[1]
		switch{
		case parts[2]=="chunk"&&r.Method=="PATCH":
			raw,e:=singleHeader(r,"Upload-Offset");if e!=nil{fail(e);return};offset,e:=fileDecimal(raw)
			if e!=nil||r.ContentLength<1||r.ContentLength>transfer.MaxChunkBytes{fail(storage.ErrInvalidPath);return}
			u,e:=f.manager.Append(ctx,a,id,offset,r.ContentLength,rd);if e!=nil{fail(e);return};fileStatus(w,200,u);return
		case parts[2]=="status"&&r.Method=="POST"&&exactEmpty(r):
			u,e:=f.manager.Status(ctx,a,id);if e!=nil{fail(e);return};fileStatus(w,200,u);return
		case parts[2]=="commit"&&r.Method=="POST"&&exactEmpty(r):
			res,e:=f.manager.Commit(ctx,a,id);if e!=nil{fail(e);return};fileJSON(w,200,uploadResult(res));return
		case parts[2]=="cancel"&&r.Method=="DELETE"&&exactEmpty(r):
			if e:=f.manager.Cancel(ctx,a,id);e!=nil{fail(e);return};w.WriteHeader(204);return
		}
	}
	fail(storage.ErrNotFound)
}
func uploadResult(r transfer.UploadResult)any{return map[string]any{"size":r.Metadata.Size,"version":r.Metadata.Version,"sha256":hex.EncodeToString(r.SHA256[:])}}
func fileEntry(e storage.DirectoryEntry)any{return map[string]any{"name":e.Name,"directory":e.Directory,"size":e.Metadata.Size,"modified":e.Metadata.Modified,"version":e.Metadata.Version}}

func fileRange(raw string,size int64)(start,length int64,err error){
	if raw==""{return 0,size,nil}
	if !strings.HasPrefix(raw,"bytes=")||strings.Contains(raw,",")||size<=0{return 0,0,storage.ErrInvalidPath}
	first,last,ok:=strings.Cut(strings.TrimPrefix(raw,"bytes="),"-");if !ok{return 0,0,storage.ErrInvalidPath}
	if first==""{n,e:=fileDecimal(last);if e!=nil||n==0{return 0,0,storage.ErrInvalidPath};n=min(n,size);return size-n,n,nil}
	start,e:=fileDecimal(first);if e!=nil||start>=size{return 0,0,storage.ErrInvalidPath}
	end:=size-1
	if last!=""{end,e=fileDecimal(last);if e!=nil||end<start{return 0,0,storage.ErrInvalidPath};end=min(end,size-1)}
	return start,end-start+1,nil
}
func(f *FileService) readObject(w http.ResponseWriter,r *http.Request,a transfer.Admission,name string,rc *http.ResponseController,idle time.Duration){
	raw,e:=singleHeader(r,"Range");if e!=nil{fileError(w,e);return}
	// Do not honor conditional range validators not supported by this API.
	if r.Header.Get("If-Range")!=""{raw=""}
	sent:=false
	_,e=f.manager.StreamFile(r.Context(),a,name,func(m storage.Metadata)(int64,int64,io.Writer,error){
		offset,length,e:=fileRange(raw,m.Size)
		if e!=nil{
			w.Header().Set("Content-Range","bytes */"+strconv.FormatInt(m.Size,10));w.WriteHeader(416);sent=true;return 0,0,nil,e
		}
		w.Header().Set("Content-Type","application/octet-stream")
		w.Header().Set("Content-Disposition","attachment")
		w.Header().Set("Accept-Ranges","bytes")
		w.Header().Set("File-Version",m.Version)
		w.Header().Set("Content-Length",strconv.FormatInt(length,10))
		code:=200
		if raw!=""{code=206;w.Header().Set("Content-Range","bytes "+strconv.FormatInt(offset,10)+"-"+strconv.FormatInt(offset+length-1,10)+"/"+strconv.FormatInt(m.Size,10))}
		_ = rc.SetWriteDeadline(nextDeadline(r.Context(),idle));w.WriteHeader(code);sent=true
		if r.Method=="HEAD"{return offset,length,nil,nil}
		return offset,length,deadlineWriter{r.Context(),rc,w,idle},nil
	})
	if e!=nil{
		if !sent{fileError(w,e);return}
		if errors.Is(e,storage.ErrInvalidPath){return} // 416 already sent
		// A failed streaming response must not appear complete.
		panic(http.ErrAbortHandler)
	}
}
