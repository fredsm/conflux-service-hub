//go:build linux

package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/testutil"
	"github.com/fredsm/conflux-service-hub/internal/vault"
"github.com/quic-go/quic-go/http3"
)

func TestHTTPSFileServiceLive(t *testing.T){
 t.Run("tcp",func(t *testing.T){testHTTPSFileServiceLive(t,false)})
 t.Run("http3",func(t *testing.T){testHTTPSFileServiceLive(t,true)})
}
func testHTTPSFileServiceLive(t *testing.T, h3 bool){
	ctx:=context.Background()
	db:=filepath.Join(t.TempDir(),"db");root:=t.TempDir()
	a,e:=OpenWithFileServices(ctx,db,vault.DefaultKeyDir(db),nil,[]string{root},nil,true,[]string{root})
	if e!=nil{t.Fatal(e)};defer a.Close()
	now:=time.Now().Truncate(time.Second)
	if e=a.Store.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	cred,e:=a.Store.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
	actor:=store.SessionActor{UserID:cred.UserID,TokenHash:[]byte("session-hash")}
	if _,e=a.Store.CompleteLogin(ctx,cred,"session",actor.TokenHash,now);e!=nil{t.Fatal(e)}
	if _,e=a.Store.CreateClient(ctx,actor,"watch","Watch","",now);e!=nil{t.Fatal(e)}
	on:=true;if _,e=a.Store.UpdateClient(ctx,actor,"watch",store.ClientUpdate{Enabled:&on},now);e!=nil{t.Fatal(e)}
	scopes:=[]security.Scope{{Resource:"flux:files",Action:"read"},{Resource:"flux:files",Action:"write"}}
	issued,e:=a.Store.IssueClientCredential(ctx,actor,"watch","first",scopes,time.Hour,now);if e!=nil{t.Fatal(e)}
	second,e:=a.Store.IssueClientCredential(ctx,actor,"watch","second",scopes,time.Hour,now);if e!=nil{t.Fatal(e)}
	policy:=store.PolicyChange{ClientID:"watch",Enabled:true,PolicyDefinition:security.PolicyDefinition{Name:"Files",Rules:[]security.Rule{{Effect:"allow",Scope:scopes[0]},{Effect:"allow",Scope:scopes[1]}}}}
	if _,e=a.Store.PutPolicy(ctx,actor,"files-policy",policy,now);e!=nil{t.Fatal(e)}
	put:=func(d connectivity.Definition,rev int64){t.Helper();if _,e:=a.Vault.PutConnectivity(ctx,actor,d,rev,now);e!=nil{t.Fatalf("put %s: %v",d.ID,e)}}
	ops:=[]string{"read","stat","list","create","overwrite","delete","mkdir","rename","rmdir"}
	put(connectivity.Definition{ID:"files-root",Name:"Root",Kind:connectivity.StorageKind,Configuration:connectivity.Configuration{Storage:&connectivity.Storage{Root:root,Writable:true}}},0)
	put(connectivity.Definition{ID:"files-share",Name:"Share",Kind:connectivity.FileShareKind,Configuration:connectivity.Configuration{FileShare:&connectivity.FileShare{StorageID:"files-root",Writable:true,Quota:connectivity.FileQuota{MaxBytes:1<<20,MaxFiles:100,MaxPendingBytes:1<<20},Grants:[]connectivity.FileGrant{{ClientID:"watch",Effect:"allow",Operations:ops}}}}},0)
	d:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:"files",Name:"Files",Type:flux.FileServiceType,Runtime:flux.Embedded,Enabled:true,ResourceRefs:[]string{"files-share"},Settings:json.RawMessage(`{"share_id":"files-share","operations":["read","stat","list","create","overwrite","delete","mkdir","rename","rmdir"],"max_file_bytes":1048576,"resume_retention_seconds":3600}`)}
	if _,e=a.Orchestrator.Apply(ctx,d,0);e!=nil{t.Fatal(e)}
	ca:=testutil.NewCA(t,now,"Root")
	cert,key:=ca.Issue(t,now,x509.ExtKeyUsageServerAuth,"127.0.0.1",now.Add(time.Hour))
	if _,e=a.Vault.Create(ctx,actor,store.VaultCreate{ID:"ca",Type:"certificate",Name:"CA",Value:testutil.StringJSON(t,ca.PEM)},now);e!=nil{t.Fatal(e)}
	if _,e=a.Vault.Create(ctx,actor,store.VaultCreate{ID:"keypair",Type:"tls-keypair",Name:"Server",Value:testutil.PairJSON(t,cert,key)},now);e!=nil{t.Fatal(e)}
	put(connectivity.Definition{ID:"trust",Name:"Trust",Kind:connectivity.TrustKind,Configuration:connectivity.Configuration{Trust:&connectivity.TrustProfile{Mode:"custom",Authorities:[]connectivity.VaultVersionRef{{Ref:"vault://ca",Version:1}}}}},0)
	put(connectivity.Definition{ID:"server-cert",Name:"Cert",Kind:connectivity.CertificateKind,Configuration:connectivity.Configuration{Certificate:&connectivity.CertificateProfile{Material:connectivity.VaultVersionRef{Ref:"vault://keypair",Version:1},TrustProfileID:"trust",Usage:"server",Names:[]string{"127.0.0.1"}}}},0)
	listener,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)}
	addr:=listener.Addr().String();listener.Close()
 if h3 {if e=a.Plane.EnableHTTP3Preview("edge="+addr,nil);e!=nil{t.Fatal(e)}}
	put(connectivity.Definition{ID:"edge",Name:"Edge",Kind:connectivity.ListenerKind,Configuration:connectivity.Configuration{Listener:&connectivity.Listener{Address:addr,Protocol:"https",CertificateProfileID:"server-cert",Enabled:true}}},0)
	for _,action:=range []string{"read","write"}{
		put(connectivity.Definition{ID:"route-"+action,Name:action,Kind:connectivity.RouteKind,Configuration:connectivity.Configuration{Route:&connectivity.Route{ListenerID:"edge",Host:"127.0.0.1",PathPrefix:"/"+action,FluxID:d.ID,Action:action}}},0)
	}
	if e=a.Plane.Reconcile(ctx);e!=nil{t.Fatal(e)}
	roots:=x509.NewCertPool();if !roots.AppendCertsFromPEM([]byte(ca.PEM)){t.Fatal("CA")}
	tr:=&http.Transport{TLSClientConfig:&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	client:=&http.Client{Transport:tr,Timeout:20*time.Second}
 if h3{
  qt:=&http3.Transport{TLSClientConfig:&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS13}}
  defer qt.Close()
  client.Transport=qt
 }
	request:=func(method,path,token,body string,headers map[string]string,want int)(string,http.Header){
		t.Helper()
		req,e:=http.NewRequest(method,"https://"+addr+path,strings.NewReader(body));if e!=nil{t.Fatal(e)}
		if token!=""{req.Header.Set("Authorization","Bearer "+token)}
		for k,v:=range headers{req.Header.Set(k,v)}
		res,e:=client.Do(req);if e!=nil{t.Fatal(e)};defer res.Body.Close()
		data,e:=io.ReadAll(res.Body);if e!=nil{t.Fatal(e)}
		if h3&&res.ProtoMajor!=3{t.Fatal("expected native HTTP/3")}
        if res.StatusCode!=want{t.Fatalf("%s %s: %d want %d: %s",method,path,res.StatusCode,want,data)}
		if res.Header.Get("Cache-Control")!="no-store"{t.Fatal("file response cacheable")}
		return string(data),res.Header
	}
	probe:=newFileCacheProbe(t,a,actor,now)
 request("PUT","/write/object?name=cdn-visible",issued.Token,"old",nil,201)
 probe.warm(t,"cdn-visible","old")
 _,ch:=request("HEAD","/read/object?name=cdn-visible",issued.Token,"",nil,200)
 request("PUT","/write/object?name=cdn-visible",issued.Token,"new",map[string]string{"File-Version":ch.Get("File-Version")},200)
 probe.retired(t);probe.warm(t,"cdn-visible","new")
 request("POST","/write/mutate",issued.Token,`{"operation":"delete","name":"cdn-visible"}`,map[string]string{"Content-Type":"application/json"},204)
 probe.retired(t);probe.read(t,"cdn-visible","",404)
 if h3 {
  large:=strings.Repeat("stream",65536)
  request("PUT","/write/object?name=large",issued.Token,large,nil,201)
  got,_:=request("GET","/read/object?name=large",issued.Token,"",nil,200)
  if got!=large{t.Fatal("streamed file mismatch")}
  request("PUT","/write/object?name=empty",issued.Token,"",nil,201)
  request("POST","/write/mutate",issued.Token,`{"operation":"delete","name":"empty"}`,map[string]string{"Content-Type":"application/json"},204)
  cancelH3FileUpload(t,client,"https://"+addr+"/write/object?name=interrupted",issued.Token,false,root)
  request("GET","/read/object?name=interrupted",issued.Token,"",nil,404)
 }
 request("GET","/read/object?name=missing","","",nil,401)
	request("PUT","/read/object?name=bad",issued.Token,"x",nil,405)
	request("PUT","/write/object?name=hello+world",issued.Token,"abcdef",nil,201)
	data,h:=request("GET","/read/object?name=hello+world",issued.Token,"",map[string]string{"Range":"bytes=1-3"},206)
	if data!="bcd"||h.Get("Content-Range")!="bytes 1-3/6"||h.Get("Content-Disposition")!="attachment"{t.Fatalf("download %q %v",data,h)}
	version:=h.Get("File-Version");if version==""{t.Fatal("no version")}
	request("PUT","/write/object?name=hello+world",issued.Token,"updated",map[string]string{"File-Version":version},200)
	request("GET","/read/object?name=hello+world",issued.Token,"",map[string]string{"Range":"bytes=99-"},416)
	request("PUT","/write/object?name=../bad",issued.Token,"x",nil,403)
	body,_:=request("POST","/write/uploads",issued.Token,`{"name":"resumed","expected_bytes":4}`,map[string]string{"Content-Type":"application/json"},201)
	var session struct{ID string `json:"id"`}
	if json.Unmarshal([]byte(body),&session)!=nil||session.ID==""{t.Fatal(body)}
	base:="/write/uploads/"+session.ID
	request("PATCH",base+"/chunk",issued.Token,"ab",map[string]string{"Upload-Offset":"0"},200)
	if _,e=os.Stat(filepath.Join(root,"resumed"));!os.IsNotExist(e){t.Fatal("partial file visible")}
	request("POST",base+"/status",second.Token,"",nil,403)
	request("PATCH",base+"/chunk",issued.Token,"cd",map[string]string{"Upload-Offset":"2"},200)
	request("POST",base+"/commit",issued.Token,"",nil,200)
	data,_=request("GET","/read/object?name=resumed",issued.Token,"",nil,200);if data!="abcd"{t.Fatal(data)}
	body,_=request("GET","/read/list?limit=1",issued.Token,"",nil,200)
	var page struct{Cursor string `json:"next_cursor"`};if json.Unmarshal([]byte(body),&page)!=nil||page.Cursor==""{t.Fatal(body)}
	request("GET","/read/list?limit=1&cursor="+page.Cursor,issued.Token,"",nil,200)
	request("POST","/write/mutate",issued.Token,`{"operation":"delete","name":"resumed"}`,map[string]string{"Content-Type":"application/json"},204)
	if e=a.Store.RevokeClientCredential(ctx,actor,"watch",issued.Credential.ID,now);e!=nil{t.Fatal(e)}
	request("GET","/read/object?name=hello+world",issued.Token,"",nil,401)
}
