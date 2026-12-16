package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func TestConnectivityManagementBoundary(t *testing.T) {
	ctx:=context.Background()
	db,err:=store.Open(ctx,filepath.Join(t.TempDir(),"db"));if err!=nil{t.Fatal(err)};defer db.Close()
	now:=time.Unix(1700000000,0)
	if err=db.BootstrapAdmin(ctx,"admin-id","admin","hash");err!=nil{t.Fatal(err)}
	login:=func(name,session string)(string,store.SessionActor){
		t.Helper()
		c,e:=db.CredentialByName(ctx,name);if e!=nil{t.Fatal(e)}
		raw,e:=security.RandomToken();if e!=nil{t.Fatal(e)}
		hash,_:=security.TokenHash(raw)
		if _,e=db.CompleteLogin(ctx,c,session,hash,now);e!=nil{t.Fatal(e)}
		return raw,store.SessionActor{UserID:c.UserID,TokenHash:hash}
	}
	admin,a:=login("admin","admin-session")
	if _,err=db.CreateUser(ctx,a,"operator-id","operator",security.Operator,"hash",now);err!=nil{t.Fatal(err)}
	op,_:=login("operator","operator-session")
	if _,err=db.CreateUser(ctx,a,"viewer-id","viewer",security.Viewer,"hash",now);err!=nil{t.Fatal(err)}
	viewer,_:=login("viewer","viewer-session")
	h,err:=NewHumanAuth(db);if err!=nil{t.Fatal(err)}
	h.now=func()time.Time{return now}
	handler:=HandlerWithHumanSecurity("test",db.Health,nil,nil,h)
	call:=func(method,path,body,raw string,proof bool,expected int)*httptest.ResponseRecorder{
		t.Helper()
		r:=httptest.NewRequest(method,"https://localhost/management/v1"+path,strings.NewReader(body))
		if raw!=""{r.AddCookie(&http.Cookie{Name:sessionCookie,Value:raw})}
		if proof{r.Header.Set("X-CSRF-Token",security.CSRFToken(raw))}
		if body!=""{r.Header.Set("Content-Type","application/json")}
		w:=httptest.NewRecorder()
		handler.ServeHTTP(w,r)
		if w.Code!=expected{t.Fatalf("%s %s: %d want %d: %s",method,path,w.Code,expected,w.Body.String())}
		return w
	}
	p:="/connectivity/edge"
	body:=`{"definition":{"id":"edge","name":"Edge","kind":"listener","listener":{"address":"127.0.0.1:9443","protocol":"https"}},"expected_revision":0}`
	call("GET","/connectivity","","",false,401)
	call("GET","/connectivity","",viewer,false,403)
	call("GET","/connectivity-diagnostics","","",false,401)
	call("GET","/connectivity-diagnostics","",viewer,false,403)
	call("GET","/connectivity-diagnostics","",op,false,503)
	call("PUT",p,body,op,true,403)
	call("PUT",p,body,admin,false,403)
	call("PUT",p,strings.Replace(body,`"protocol":"https"`,`"protocol":"https","private_key":"secret"`,1),admin,true,400)
	call("PUT",p,body,admin,true,200)
	call("PUT",p,body,admin,true,409)
	route:=`{"definition":{"id":"maps","name":"Maps","kind":"route","route":{"listener_id":"edge","host":"maps.home","path_prefix":"/maps","flux_id":"maps","action":"read"}},"expected_revision":0}`
	call("PUT","/connectivity/maps",route,admin,true,200)
	preview:=`{"listener_id":"edge","host":"maps.home","path":"/maps/tile","method":"GET"}`
	call("POST","/connectivity-route-preview",preview,viewer,true,403)
	call("POST","/connectivity-route-preview",preview,op,false,403)
	pview:=call("POST","/connectivity-route-preview",preview,op,true,200)
	for _,want:=range []string{`"matched":true`,`"route_id":"maps"`,`"listener_enabled":false`,`"target_desired":"missing"`,`"method_allowed":true`}{if !strings.Contains(pview.Body.String(),want){t.Fatalf("preview %s missing %s",pview.Body.String(),want)}}
	pview=call("POST","/connectivity-route-preview",strings.Replace(preview,"/maps/tile","/management/v1/system",1),op,true,200)
	if !strings.Contains(pview.Body.String(),`"code":"reserved_path"`){t.Fatal("management path preview matched")}
	call("DELETE","/connectivity/maps?expected_revision=1","",admin,true,204)
	w:=call("GET","/connectivity","",op,false,200)
	if !strings.Contains(w.Body.String(),`"mode":"configuration_only"`){t.Fatal("missing configuration-only status")}
	now=now.Add(6*time.Minute)
	call("DELETE",p+"?expected_revision=1","",admin,true,403)
	if err=db.Reauthenticate(ctx,a,"hash",now);err!=nil{t.Fatal(err)}
	call("DELETE",p+"?expected_revision=1","",admin,true,204)
	call("GET",p,"",admin,false,404)
}
