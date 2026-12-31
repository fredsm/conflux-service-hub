package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func TestClientManagementAuthorizationBoundary(t *testing.T){
	ctx:=context.Background()
	db,e:=store.Open(ctx,filepath.Join(t.TempDir(),"db"));if e!=nil{t.Fatal(e)};defer db.Close()
	now:=time.Unix(1700000000,0)
	if e=db.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	c,e:=db.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
	raw,e:=security.RandomToken();if e!=nil{t.Fatal(e)}
	hash,_:=security.TokenHash(raw)
	if _,e=db.CompleteLogin(ctx,c,"human-session",hash,now);e!=nil{t.Fatal(e)}
	h,e:=NewHumanAuth(db);if e!=nil{t.Fatal(e)};h.now=func()time.Time{return now}
	handler:=HandlerWithHumanSecurity("test",db.Health,flux.Library,nil,h)
	proof:=security.CSRFToken(raw)
	call:=func(method,path,body,bearer string,human,csrfProof,tls bool)*httptest.ResponseRecorder{
		t.Helper();url:="http://localhost";if tls{url="https://localhost"}
		r:=httptest.NewRequest(method,url+"/management/v1"+path,strings.NewReader(body))
		if body!=""{r.Header.Set("Content-Type","application/json")}
		if human{r.AddCookie(&http.Cookie{Name:sessionCookie,Value:raw})}
		if csrfProof{r.Header.Set("X-CSRF-Token",proof)}
		if bearer!=""{r.Header.Set("Authorization","Bearer "+bearer)}
		w:=httptest.NewRecorder();handler.ServeHTTP(w,r);return w
	}
	create:=`{"id":"watch","name":"CALLISTO"}`
	if w:=call("POST","/clients",create,"",true,false,true);w.Code!=403{t.Fatal("CSRF bypass")}
	w:=call("POST","/clients",create,"",true,true,true);if w.Code!=201{t.Fatalf("create: %d %s",w.Code,w.Body.String())}
	w=call("PATCH","/clients/watch",`{"enabled":true}`,"",true,true,true);if w.Code!=200{t.Fatalf("enable: %d %s",w.Code,w.Body.String())}
	if w=call("POST","/clients/watch/credentials",`{"label":"old","scopes":[]}`,"",true,true,true);w.Code!=400{t.Fatal("obsolete credential scopes accepted")}
	w=call("POST","/clients/watch/credentials",`{"label":"watch"}`,"",true,true,true)
	if w.Code!=201{t.Fatalf("issue: %d %s",w.Code,w.Body.String())}
	var issued store.IssuedCredential
	if e=json.Unmarshal(w.Body.Bytes(),&issued);e!=nil||issued.Token==""{t.Fatal("missing credential")}
	if w=call("GET","/system","",issued.Token,false,false,true);w.Code!=403{t.Fatal("default deny missing")}
	w=call("PUT","/policies/watch-system",`{"enabled":true,"expected_revision":0,"name":"system","rules":[{"effect":"allow","resource":"management:system","action":"read","methods":["GET"]}]}`,"",true,true,true)
	if w.Code!=201{t.Fatalf("policy: %d %s",w.Code,w.Body.String())}
	if w=call("GET","/system","",issued.Token,false,false,true);w.Code!=403{t.Fatal("unassigned policy granted access")}
	w=call("PUT","/clients/watch/policies/watch-system","","",true,true,true);if w.Code!=204{t.Fatalf("assign: %d %s",w.Code,w.Body.String())}
	for _,tc:=range []struct{path string;human,tls bool;status int}{
		{"/system",false,true,200},{"/system",true,true,401},{"/system",false,false,401},
		{"/library",false,true,403},{"/users",false,true,401},{"/clients",false,true,401},{"/audit",false,true,401},{"/auth/me",false,true,401},
	}{
		w=call("GET",tc.path,"",issued.Token,tc.human,false,tc.tls)
		if w.Code!=tc.status{t.Fatalf("%+v got %d %s",tc,w.Code,w.Body.String())}
	}
	w=call("GET","/clients/watch/credentials","","",true,false,true)
	if w.Code!=200||strings.Contains(w.Body.String(),issued.Token)||strings.Contains(w.Body.String(),"token_hash"){t.Fatalf("credential metadata leaked: %d %s",w.Code,w.Body.String())}
	w=call("DELETE","/clients/watch/credentials/"+issued.Credential.ID,"","",true,true,true)
	if w.Code!=204{t.Fatalf("revoke: %d %s",w.Code,w.Body.String())}
	if w=call("GET","/system","",issued.Token,false,false,true);w.Code!=401{t.Fatal("revoked token accepted")}
}
