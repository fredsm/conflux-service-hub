package management

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/testutil"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestTLSConnectivityManagement(t *testing.T){
	ctx:=context.Background()
	path:=filepath.Join(t.TempDir(),"db")
	db,e:=store.Open(ctx,path);if e!=nil{t.Fatal(e)};defer db.Close()
	now:=time.Unix(1800000000,0)
	v,e:=store.OpenVault(ctx,db,vault.NewKeyring(vault.DefaultKeyDir(path)),now);if e!=nil{t.Fatal(e)}
	if e=db.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	login:=func(name,session string)(string,store.SessionActor){
		t.Helper()
		c,e:=db.CredentialByName(ctx,name);if e!=nil{t.Fatal(e)}
		raw,e:=security.RandomToken();if e!=nil{t.Fatal(e)}
		hash,_:=security.TokenHash(raw)
		if _,e=db.CompleteLogin(ctx,c,session,hash,now);e!=nil{t.Fatal(e)}
		return raw,store.SessionActor{UserID:c.UserID,TokenHash:hash}
	}
	admin,a:=login("admin","admin-session")
	if _,e=db.CreateUser(ctx,a,"operator-id","operator",security.Operator,"hash",now);e!=nil{t.Fatal(e)}
	op,_:=login("operator","operator-session")
	h,e:=NewHumanAuth(db);if e!=nil{t.Fatal(e)}
	h.now=func()time.Time{return now};h.AttachVault(v)
	handler:=HandlerWithHumanSecurity("test",db.Health,nil,nil,h)
	call:=func(method,path,body,token string,proof bool,want int)*httptest.ResponseRecorder{
		t.Helper()
		r:=httptest.NewRequest(method,"https://localhost/management/v1"+path,strings.NewReader(body))
		if token!=""{r.AddCookie(&http.Cookie{Name:sessionCookie,Value:token})}
		if proof{r.Header.Set("X-CSRF-Token",security.CSRFToken(token))}
		if body!=""{r.Header.Set("Content-Type","application/json")}
		w:=httptest.NewRecorder();handler.ServeHTTP(w,r)
		if w.Code!=want{t.Fatalf("%s %s: %d want %d: %s",method,path,w.Code,want,w.Body.String())}
		if strings.Contains(w.Body.String(),"PRIVATE KEY")||strings.Contains(w.Body.String(),"BEGIN CERTIFICATE")||strings.Contains(w.Body.String(),`"ciphertext"`){t.Fatal("secret material returned")}
		return w
	}
	root:=testutil.NewCA(t,now,"Root")
	cert,key:=root.Issue(t,now,x509.ExtKeyUsageServerAuth,"edge.internal",now.Add(24*time.Hour))
	create:=func(id,kind string,value json.RawMessage){
		t.Helper()
		raw,e:=json.Marshal(map[string]any{"id":id,"type":kind,"name":id,"value":value});if e!=nil{t.Fatal(e)}
		defer clear(raw)
		call("POST","/vault",string(raw),admin,true,201)
	}
	create("root","certificate",testutil.StringJSON(t,root.PEM))
	create("pair","tls-keypair",testutil.PairJSON(t,cert,key))
	trust:=`{"expected_revision":0,"definition":{"id":"trust","name":"Local trust","kind":"trust","trust":{"mode":"custom","authorities":[{"ref":"vault://root","version":1}]}}}`
	pair:=`{"expected_revision":0,"definition":{"id":"server-cert","name":"Edge certificate","kind":"certificate-profile","certificate":{"material":{"ref":"vault://pair","version":1},"trust_profile_id":"trust","usage":"server","names":["edge.internal"]}}}`
	call("PUT","/connectivity/trust",trust,op,true,403)
	call("PUT","/connectivity/trust",trust,admin,false,403)
	call("PUT","/connectivity/trust",trust,admin,true,200)
	call("PUT","/connectivity/server-cert",strings.Replace(pair,"edge.internal","wrong.internal",1),admin,true,400)
	call("PUT","/connectivity/server-cert",pair,admin,true,200)
	status:=call("GET","/connectivity/server-cert/tls-status","",op,false,200)
	if !strings.Contains(status.Body.String(),`"valid":true`)||!strings.Contains(status.Body.String(),`"sha256":`){t.Fatal("certificate status missing")}
	call("GET","/connectivity/server-cert/tls-status","","",false,401)
	call("PUT","/vault/pair/grants/demo","",admin,true,400)
	call("PATCH","/vault/pair",`{"enabled":false,"expected_revision":1}`,admin,true,200)
	status=call("GET","/connectivity/server-cert/tls-status","",op,false,200)
	if !strings.Contains(status.Body.String(),`"valid":false`){t.Fatal("disabled secret still valid")}
	call("DELETE","/vault/pair?expected_revision=2","",admin,true,409)
	call("POST","/clients",`{"id":"watch","name":"Watch"}`,admin,true,201)
	call("PATCH","/clients/watch",`{"enabled":true}`,admin,true,200)
	leaf,_:=root.Issue(t,now,x509.ExtKeyUsageClientAuth,"watch.internal",now.Add(time.Hour))
	raw,e:=json.Marshal(map[string]any{"label":"watch","trust_profile_id":"trust","certificate_pem":leaf,"scopes":[]security.Scope{{Resource:"flux:maps",Action:"read"}}});if e!=nil{t.Fatal(e)}
	call("POST","/clients/watch/certificates",string(raw),op,true,403)
	call("POST","/clients/watch/certificates",string(raw),admin,false,403)
	w:=call("POST","/clients/watch/certificates",string(raw),admin,true,201)
	var enrolled store.ClientCertificate
	if e=json.Unmarshal(w.Body.Bytes(),&enrolled);e!=nil||len(enrolled.Fingerprint)!=64{t.Fatalf("certificate metadata: %v",e)}
	call("GET","/clients/watch/certificates","",admin,false,200)
	call("DELETE","/clients/watch/certificates/"+enrolled.Fingerprint,"",admin,true,204)
	call("POST","/clients/watch/certificates",string(raw),admin,true,409)
}
