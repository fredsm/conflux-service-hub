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
 "github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func TestHumanHTTPSBoundaryAndRBAC(t *testing.T){
	ctx:=context.Background()
	db,e:=store.Open(ctx,filepath.Join(t.TempDir(),"db"));if e!=nil{t.Fatal(e)};defer db.Close()
	hash,e:=security.HashPassword([]byte("test administrator password"));if e!=nil{t.Fatal(e)}
	if e=db.BootstrapAdmin(ctx,"admin-id","admin",hash);e!=nil{t.Fatal(e)}
	h,e:=NewHumanAuth(db);if e!=nil{t.Fatal(e)}
	now:=time.Unix(1700000000,0);h.now=func()time.Time{return now}
	journal:=diagnostics.New(8)
 journal.Record("orchestrator","one","apply",true)
 handler:=HandlerWithHumanSecurity("test",db.Health,flux.Library,nil,h,journal)
	req:=func(method,path,body string,c *http.Cookie,csrf,origin string,tls bool)*httptest.ResponseRecorder{
		t.Helper()
		url:="http://localhost";if tls{url="https://localhost"}
		r:=httptest.NewRequest(method,url+"/management/v1"+path,strings.NewReader(body))
		if body!=""{r.Header.Set("Content-Type","application/json")}
		if c!=nil{r.AddCookie(c)}
		if csrf!=""{r.Header.Set("X-CSRF-Token",csrf)}
		if origin!=""{r.Header.Set("Origin",origin)}
		w:=httptest.NewRecorder();handler.ServeHTTP(w,r);return w
	}
	adminJSON:=`{"username":"admin","password":"test administrator password"}`
	if w:=req("POST","/auth/login",adminJSON,nil,"","",false);w.Code!=426{t.Fatalf("HTTP login: %d",w.Code)}
	if w:=req("POST","/auth/login",adminJSON,nil,"","https://evil.test",true);w.Code!=403{t.Fatalf("cross origin: %d",w.Code)}
	if w:=req("POST","/auth/login",`{"username":"admin","password":"wrong"}`,nil,"","",true);w.Code!=401{t.Fatalf("invalid password: %d",w.Code)}
	w:=req("POST","/auth/login",adminJSON,nil,"","https://localhost",true)
	if w.Code!=200{t.Fatalf("login: %d %s",w.Code,w.Body.String())}
	cookies:=w.Result().Cookies();if len(cookies)!=1{t.Fatal("missing session cookie")}
	c:=cookies[0]
	if c.Name!=sessionCookie||!c.Secure||!c.HttpOnly||c.SameSite!=http.SameSiteStrictMode||c.Domain!=""||c.Path!="/"{t.Fatalf("unsafe cookie: %+v",c)}
	if strings.Contains(w.Body.String(),c.Value)||strings.Contains(w.Body.String(),hash){t.Fatal("credential leaked")}
	var response struct{CSRF string `json:"csrf_token"`}
	if e=json.Unmarshal(w.Body.Bytes(),&response);e!=nil||response.CSRF==""{t.Fatal("missing CSRF")}
	proof:=response.CSRF
	if w=req("GET","/system","",nil,"","",true);w.Code!=401{t.Fatal("anonymous system access")}
	if w=req("GET","/system","",c,"","",false);w.Code!=401{t.Fatal("HTTP session accepted")}
	if w=req("GET","/system","",c,"","",true);w.Code!=200{t.Fatalf("authorized system: %d %s",w.Code,w.Body.String())}
	create:=`{"username":"viewer","role":"viewer","password":"viewer test password"}`
	if w=req("POST","/users",create,c,"","",true);w.Code!=403{t.Fatal("missing CSRF accepted")}
	if w=req("POST","/users",create,c,proof,"https://evil.test",true);w.Code!=403{t.Fatal("cross-origin mutation accepted")}
	if w=req("POST","/users",create,c,proof,"https://localhost",true);w.Code!=201{t.Fatalf("create viewer: %d %s",w.Code,w.Body.String())}
	var viewer store.User
	if e=json.Unmarshal(w.Body.Bytes(),&viewer);e!=nil||viewer.ID==""{t.Fatalf("viewer response: %v",e)}
	w=req("POST","/auth/login",`{"username":"viewer","password":"viewer test password"}`,nil,"","",true)
	if w.Code!=200{t.Fatalf("viewer login: %d %s",w.Code,w.Body.String())}
	vc:=w.Result().Cookies()[0]
	if w=req("GET","/system","",vc,"","",true);w.Code!=200{t.Fatal("viewer cannot view system")}
 if w=req("GET","/diagnostics/history","",nil,"","",true);w.Code!=401{t.Fatal("anonymous diagnostics",w.Code)}
 if w=req("GET","/diagnostics/history","",vc,"","",false);w.Code!=401{t.Fatal("insecure diagnostics",w.Code)}
 if w=req("GET","/diagnostics/history?component=orchestrator","",vc,"","",true);w.Code!=200||!strings.Contains(w.Body.String(),`"fluxId":"one"`){t.Fatal("diagnostic history",w.Code,w.Body.String())}
 if w=req("GET","/diagnostics/export?kind=trace","",vc,"","",true);w.Code!=200||!strings.Contains(w.Body.String(),`"enabled":false`)||!strings.HasPrefix(w.Header().Get("Content-Disposition"),"attachment;"){t.Fatal("diagnostic export",w.Code,w.Body.String())}
 if w=req("GET","/diagnostics/export?kind=trace&success=true","",vc,"","",true);w.Code!=400||w.Header().Get("Content-Disposition")!=""{t.Fatal("invalid filter",w.Code)}
 for _,path:=range []string{"/management/v1/diagnostics/history","/management/v1/diagnostics/export"}{p:=httptest.NewRecorder();ProbeHandler("test",db.Health).ServeHTTP(p,httptest.NewRequest("GET",path,nil));if p.Code!=404{t.Fatal("diagnostic probe exposure")}}
 if w=req("GET","/observability","",nil,"","",true);w.Code!=401{t.Fatal("anonymous observability",w.Code)}
 if w=req("GET","/observability","",vc,"","",false);w.Code!=401{t.Fatal("HTTP observability",w.Code)}
 if w=req("GET","/observability","",vc,"","",true);w.Code!=200{t.Fatal("viewer observability",w.Code,w.Body.String())}
 var metrics platformSnapshot
 if err:=json.Unmarshal(w.Body.Bytes(),&metrics);err!=nil||metrics.Components["core"]!="ready"||metrics.Health!="unknown"||metrics.Database.MaxConnections!=1||metrics.Process.Goroutines<1{t.Fatal("invalid observability response",err,w.Body.String())}
 if strings.Contains(w.Body.String(),c.Value)||strings.Contains(w.Body.String(),vc.Value)||strings.Contains(w.Body.String(),"protected_addresses"){t.Fatal("observability disclosure")}
 probe:=httptest.NewRecorder()
 ProbeHandler("test",db.Health).ServeHTTP(probe,httptest.NewRequest("GET","/management/v1/observability",nil))
 if probe.Code!=404{t.Fatal("observability on updater probe",probe.Code)}

	if w=req("GET","/updates","",vc,"","",true);w.Code!=403{t.Fatal("viewer accessed update manager")}
 blueprintDefinition:=`{"api_version":"conflux/blueprint/v1alpha1","id":"example","name":"Example","services":[{"definition":{"apiVersion":"conflux/v1alpha1","id":"one","name":"One","type":"direct-handler","runtime":"embedded","enabled":true,"settings":{"mode":"static","methods":["GET"],"static_format":"text","static_body":"hello"}}}]}`
 blueprintBody:=`{"definition":`+blueprintDefinition+`,"expected_revision":0}`
 if w=req("GET","/blueprints","",nil,"","",true);w.Code!=401{t.Fatal("anonymous blueprint access",w.Code)}
 if w=req("PUT","/blueprints/example",blueprintBody,vc,proof,"",true);w.Code!=403{t.Fatal("viewer wrote blueprint",w.Code)}
 if w=req("PUT","/blueprints/example",blueprintBody,c,"","",true);w.Code!=403{t.Fatal("missing CSRF",w.Code)}
 if w=req("POST","/blueprints/validate",blueprintDefinition,c,proof,"",true);w.Code!=200{t.Fatal("blueprint validation",w.Code,w.Body.String())}
 if w=req("PUT","/blueprints/example",blueprintBody,c,proof,"",true);w.Code!=200{t.Fatal("blueprint create",w.Code,w.Body.String())}
 if w=req("PUT","/blueprints/example",blueprintBody,c,proof,"",true);w.Code!=409{t.Fatal("stale blueprint",w.Code)}
 if w=req("GET","/blueprints", "",vc,"","",true);w.Code!=200||!strings.Contains(w.Body.String(),`"deployment_available":false`){t.Fatal("blueprint read",w.Code,w.Body.String())}
 if w=req("GET","/blueprints/example/revisions/1","",c,"","",true);w.Code!=200{t.Fatal("blueprint history",w.Code)}
 if w=req("GET","/blueprints/example/revisions","",c,"","",true);w.Code!=200{t.Fatal("blueprint history list",w.Code)}
 gitBody:=`{"definition":{"id":"git-source","name":"Source","provider":"github","repository":"owner/repo","ref_kind":"branch","ref":"main","path":"blueprints","enabled":true},"expected_revision":0}`
 if w=req("GET","/git-repositories","",nil,"","",true);w.Code!=401{t.Fatal("anonymous Git access",w.Code)}
 if w=req("GET","/git-repositories","",vc,"","",true);w.Code!=403{t.Fatal("viewer Git access",w.Code)}
 if w=req("PUT","/git-repositories/git-source",gitBody,c,"","",true);w.Code!=403{t.Fatal("Git CSRF",w.Code)}
 if w=req("PUT","/git-repositories/git-source",gitBody,c,proof,"",true);w.Code!=200{t.Fatal("Git registry",w.Code,w.Body.String())}
 if w=req("GET","/git-repositories/git-source/status","",c,"","",true);w.Code!=200||!strings.Contains(w.Body.String(),"never-refreshed"){t.Fatal("Git status",w.Code,w.Body.String())}
 if w=req("PUT","/git-repositories/git-source",gitBody,c,proof,"",true);w.Code!=409{t.Fatal("Git stale revision",w.Code)}
 if w=req("GET","/git-repositories/git-source/revisions/1","",c,"","",true);w.Code!=200{t.Fatal("Git history",w.Code)}
 if w=req("GET","/git-repositories/git-source/snapshots","",c,"","",true);w.Code!=200{t.Fatal("Git snapshots",w.Code)}
 softwareBody:=`{"definition":{"id":"test-registry","name":"Test","provider":"manual","enabled":true},"expected_revision":0}`
 if w=req("GET","/software/registries","",nil,"","",true);w.Code!=401{t.Fatal("anonymous software access",w.Code)}
 if w=req("PUT","/software/registries/test-registry",softwareBody,vc,proof,"",true);w.Code!=403{t.Fatal("viewer wrote registry",w.Code)}
 if w=req("PUT","/software/registries/test-registry",softwareBody,c,"","",true);w.Code!=403{t.Fatal("missing CSRF",w.Code)}
 if w=req("PUT","/software/registries/test-registry",softwareBody,c,proof,"",true);w.Code!=200{t.Fatal("registry create",w.Code,w.Body.String())}
 if w=req("GET","/software/registries","",vc,"","",true);w.Code!=200||!strings.Contains(w.Body.String(),`"execution_available":false`){t.Fatal("metadata read",w.Code,w.Body.String())}
 if w=req("PUT","/software/registries/test-registry",softwareBody,c,proof,"",true);w.Code!=409{t.Fatal("stale software update",w.Code)}
 if w=req("GET","/software/registries/test-registry/revisions/1","",c,"","",true);w.Code!=200{t.Fatal("history",w.Code)}
 defBody:=`{"definition":{"id":"test-app","name":"App","registry_id":"test-registry","registry_revision":1,"enabled":true,"channel":"exact","version":"v1","trust":{"mode":"retain-only"}},"expected_revision":0}`
 if w=req("PUT","/software/definitions/test-app",defBody,c,proof,"",true);w.Code!=200{t.Fatal("definition",w.Code,w.Body.String())}
 releaseBody:=`{"expected_revision":1,"release":{"source_id":"v1","version":"v1","published_at":1,"prerelease":false,"assets":[{"id":"linux","name":"app-linux-amd64","platform":{"os":"linux","arch":"amd64"},"size":123}]}}`
 if w=req("POST","/software/definitions/test-app/releases",releaseBody,vc,proof,"",true);w.Code!=403{t.Fatal("viewer wrote release",w.Code)}
 if w=req("POST","/software/definitions/test-app/releases",releaseBody,c,"","",true);w.Code!=403{t.Fatal("release CSRF",w.Code)}
 if w=req("POST","/software/definitions/test-app/releases",releaseBody,c,proof,"",true);w.Code!=200||!strings.Contains(w.Body.String(),"selected_release_id"){t.Fatal("manual registration",w.Code,w.Body.String())}
 if w=req("GET","/software/definitions/test-app/releases","",vc,"","",true);w.Code!=200||!strings.Contains(w.Body.String(),`"acquisition_available":false`){t.Fatal("release history",w.Code,w.Body.String())}
 if w=req("POST","/software/definitions/test-app/discover",`{"expected_revision":1}`,c,proof,"",true);w.Code!=400{t.Fatal("manual discovery admitted",w.Code)}


 if w=req("POST","/updates",`{"action":"check"}`,c,"","",true);w.Code!=403{t.Fatal("update accepted without CSRF")}
 if w=req("GET","/users","",vc,"","",true);w.Code!=403{t.Fatal("viewer listed users")}
	if w=req("GET","/audit","",vc,"","",true);w.Code!=403{t.Fatal("viewer read audit")}
	now=now.Add(6*time.Minute)
 if w=req("POST","/updates",`{"action":"check"}`,c,proof,"https://localhost",true);w.Code!=403||!strings.Contains(w.Body.String(),"reauthentication_required"){t.Fatal("update accepted without recent authentication")}
	if w=req("PATCH","/users/"+viewer.ID,`{"enabled":false}`,c,proof,"",true);w.Code!=403||!strings.Contains(w.Body.String(),"reauthentication_required"){t.Fatalf("reauth gate: %d %s",w.Code,w.Body.String())}
	if w=req("POST","/auth/reauthenticate",`{"password":"test administrator password"}`,c,proof,"",true);w.Code!=204{t.Fatalf("reauth: %d %s",w.Code,w.Body.String())}
	if w=req("PATCH","/users/"+viewer.ID,`{"enabled":false}`,c,proof,"",true);w.Code!=200{t.Fatalf("disable: %d %s",w.Code,w.Body.String())}
	if w=req("GET","/system","",vc,"","",true);w.Code!=401{t.Fatal("disabled user session active")}
	if w=req("GET","/audit?limit=2","",c,"","",true);w.Code!=200||strings.Contains(w.Body.String(),"password\"")||strings.Contains(w.Body.String(),c.Value){t.Fatalf("audit: %d %s",w.Code,w.Body.String())}
	if w=req("POST","/auth/logout","",c,proof,"",true);w.Code!=204{t.Fatalf("logout: %d %s",w.Code,w.Body.String())}
	if w=req("GET","/system","",c,"","",true);w.Code!=401{t.Fatal("logged out cookie accepted")}
}
