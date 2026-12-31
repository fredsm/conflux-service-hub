//go:build linux

package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
 "encoding/base64"
 "encoding/xml"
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

func TestWebDAVLive(t *testing.T){
 t.Run("tcp",func(t *testing.T){testWebDAVLive(t,false)})
 t.Run("http3",func(t *testing.T){testWebDAVLive(t,true)})
}
func testWebDAVLive(t *testing.T, h3 bool){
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
	issued,e:=a.Store.IssueClientCredential(ctx,actor,"watch","first",time.Hour,now);if e!=nil{t.Fatal(e)}
	if _,e=a.Store.CreateClient(ctx,actor,"reader","Reader","",now);e!=nil{t.Fatal(e)}
 if _,e=a.Store.UpdateClient(ctx,actor,"reader",store.ClientUpdate{Enabled:&on},now);e!=nil{t.Fatal(e)}
 readOnly,e:=a.Store.IssueClientCredential(ctx,actor,"reader","read-only",time.Hour,now);if e!=nil{t.Fatal(e)}
 policy:=fixturePolicyChange{ClientID:"watch",Enabled:true,PolicyDefinition:security.PolicyDefinition{Name:"Files",Rules:[]security.Rule{{Effect:"allow",Scope:scopes[0]},{Effect:"allow",Scope:scopes[1]}}}}
	if _,e=putFixturePolicy(a.Store,ctx,actor,"files-policy",policy,now);e!=nil{t.Fatal(e)}
 if _,e=putFixturePolicy(a.Store,ctx,actor,"reader-files",fixturePolicyChange{ClientID:"reader",Enabled:true,PolicyDefinition:security.PolicyDefinition{Name:"Reader",Rules:[]security.Rule{{Effect:"allow",Scope:scopes[0]}}}},now);e!=nil{t.Fatal(e)}
	put:=func(d connectivity.Definition,rev int64){t.Helper();if _,e:=a.Vault.PutConnectivity(ctx,actor,d,rev,now);e!=nil{t.Fatalf("put %s: %v",d.ID,e)}}
	ops:=[]string{"read","stat","list","create","overwrite","delete","mkdir","rename","rmdir"}
	put(connectivity.Definition{ID:"files-root",Name:"Root",Kind:connectivity.StorageKind,Configuration:connectivity.Configuration{Storage:&connectivity.Storage{Root:root,Writable:true}}},0)
	put(connectivity.Definition{ID:"files-share",Name:"Share",Kind:connectivity.FileShareKind,Configuration:connectivity.Configuration{FileShare:&connectivity.FileShare{StorageID:"files-root",Writable:true,Quota:connectivity.FileQuota{MaxBytes:1<<20,MaxFiles:100,MaxPendingBytes:1<<20},Grants:[]connectivity.FileGrant{{ClientID:"watch",Effect:"allow",Operations:ops},{ClientID:"reader",Effect:"allow",Operations:ops}}}}},0)
	d:=flux.Definition{APIVersion:"conflux/v1alpha1",ID:"files",Name:"Files",Type:flux.WebDAVType,Runtime:flux.Embedded,Enabled:true,ResourceRefs:[]string{"files-share"},Settings:json.RawMessage(`{"share_id":"files-share","operations":["read","stat","list","create","overwrite","delete","mkdir","rename","rmdir"],"max_file_bytes":1048576}`)}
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
	put(connectivity.Definition{ID:"route-dav",Name:"DAV",Kind:connectivity.RouteKind,Configuration:connectivity.Configuration{Route:&connectivity.Route{ListenerID:"edge",Host:"127.0.0.1",PathPrefix:"/dav",FluxID:d.ID,Action:"webdav"}}},0)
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
		if token!=""{user:="watch";if token==readOnly.Token{user="reader"};req.SetBasicAuth(user,token)}
		for k,v:=range headers{req.Header.Set(k,v)}
		res,e:=client.Do(req);if e!=nil{t.Fatal(e)};defer res.Body.Close()
		data,e:=io.ReadAll(res.Body);if e!=nil{t.Fatal(e)}
		if h3&&res.ProtoMajor!=3{t.Fatal("expected native HTTP/3")}
        if res.StatusCode!=want{t.Fatalf("%s %s: %d want %d: %s",method,path,res.StatusCode,want,data)}
		if res.Header.Get("Cache-Control")!="no-store"{t.Fatal("file response cacheable")}
		return string(data),res.Header
	}

 probe:=newFileCacheProbe(t,a,actor,now)
 request("PUT","/dav/cdn-visible",issued.Token,"old",nil,201)
 probe.warm(t,"cdn-visible","old")
 request("PUT","/dav/cdn-visible",issued.Token,"new",map[string]string{"If-Match":"*"},204)
 probe.retired(t);probe.warm(t,"cdn-visible","new")
 request("MOVE","/dav/cdn-visible",issued.Token,"",map[string]string{"Destination":"/dav/cdn-moved","Overwrite":"F"},201)
 probe.retired(t);probe.read(t,"cdn-visible","",404);probe.warm(t,"cdn-moved","new")
 request("DELETE","/dav/cdn-moved",issued.Token,"",nil,204)
 probe.retired(t);probe.read(t,"cdn-moved","",404)
 if h3 {
  large:=strings.Repeat("stream",65536)
  request("PUT","/dav/large",issued.Token,large,nil,201)
  got,_:=request("GET","/dav/large",issued.Token,"",nil,200)
  if got!=large{t.Fatal("streamed DAV mismatch")}
  request("PUT","/dav/empty",issued.Token,"",nil,201)
  request("DELETE","/dav/empty",issued.Token,"",nil,204)
  cancelH3FileUpload(t,client,"https://"+addr+"/dav/interrupted",issued.Token,true,root)
  request("GET","/dav/interrupted",issued.Token,"",nil,404)
 }
 request("OPTIONS","/dav/","","",nil,401)
 _,h:=request("OPTIONS","/dav/",issued.Token,"",nil,200);if !strings.Contains(h.Get("Allow"),"PROPFIND"){t.Fatal(h)}
 request("MKCOL","/dav/maps/",readOnly.Token,"",nil,403)
 request("OPTIONS","/dav/",issued.Token,"",map[string]string{"Authorization":"Basic "+base64.StdEncoding.EncodeToString([]byte("wrong:"+issued.Token))},401)
 request("OPTIONS","/dav/",issued.Token,"",map[string]string{"Authorization":"Bearer "+issued.Token},200)
 request("MKCOL","/dav/maps/",issued.Token,"",nil,201)
 request("PUT","/dav/maps/hello%20world",issued.Token,"abcdef",nil,201)
 request("GET","/dav/maps/hello%20world",readOnly.Token,"",nil,200)
 data,h:=request("GET","/dav/maps/hello%20world",issued.Token,"",map[string]string{"Range":"bytes=1-3"},206)
 if data!="bcd"||h.Get("Content-Range")!="bytes 1-3/6"||h.Get("ETag")==""{t.Fatalf("download %q %v",data,h)}
 request("PUT","/dav/maps/hello%20world",issued.Token,"bad",map[string]string{"If-None-Match":"*"},412)
 request("PUT","/dav/maps/hello%20world",issued.Token,"updated",map[string]string{"If-Match":"*"},204)
 body,_:=request("PROPFIND","/dav/maps/",issued.Token,`<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:getetag/><D:unknown/></D:prop></D:propfind>`,map[string]string{"Depth":"1","Content-Type":"application/xml"},207)
 var multi struct{XMLName xml.Name;Responses []struct{Href string `xml:"href"`} `xml:"response"`}
 if e=xml.Unmarshal([]byte(body),&multi);e!=nil||multi.XMLName.Space!="DAV:"||len(multi.Responses)!=2||multi.Responses[1].Href!="/dav/maps/hello%20world"||!strings.Contains(body,"404 Not Found"){t.Fatalf("multistatus %s %v",body,e)}
 request("PROPFIND","/dav/",issued.Token,"",map[string]string{"Depth":"infinity"},403)
 request("MOVE","/dav/maps/hello%20world",issued.Token,"",map[string]string{"Destination":"https://elsewhere.invalid/dav/renamed"},403)
 request("MOVE","/dav/maps/hello%20world",issued.Token,"",map[string]string{"Destination":"https://"+addr+"/dav/maps/renamed","Overwrite":"F"},201)
 request("DELETE","/dav/maps/",issued.Token,"",nil,409)
 request("DELETE","/dav/maps/renamed",issued.Token,"",nil,204)
 request("DELETE","/dav/maps/",issued.Token,"",nil,204)
 if _,e=os.Stat(filepath.Join(root,"maps"));!os.IsNotExist(e){t.Fatal("directory not removed")}
 request("PUT","/dav/%2e%2e/escape",issued.Token,"bad",nil,400)
 request("PUT","/dav/a%2Fb",issued.Token,"bad",nil,400)
 request("PROPPATCH","/dav/",issued.Token,"",nil,405)
 if e=a.Store.RevokeClientCredential(ctx,actor,"watch",issued.Credential.ID,now);e!=nil{t.Fatal(e)}
 request("PROPFIND","/dav/",issued.Token,"",map[string]string{"Depth":"0"},401)
}
