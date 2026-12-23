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

func TestSetupAdminHTTPSAndOneTime(t *testing.T){
 ctx:=context.Background()
 db,err:=store.Open(ctx,filepath.Join(t.TempDir(),"db"));if err!=nil{t.Fatal(err)};defer db.Close()
 h,err:=NewHumanAuth(db);if err!=nil{t.Fatal(err)}
 now:=time.Unix(1700000000,0);h.now=func()time.Time{return now}
 handler:=HandlerWithHumanSecurity("test",db.Health,flux.Library,nil,h)
 req:=func(method,scheme,origin,body string)*httptest.ResponseRecorder{
  r:=httptest.NewRequest(method,scheme+"://localhost/management/v1/auth/setup",strings.NewReader(body))
  if body!=""{r.Header.Set("Content-Type","application/json")}
  if origin!=""{r.Header.Set("Origin",origin)}
  w:=httptest.NewRecorder();handler.ServeHTTP(w,r);return w
 }
 raw,err:=db.IssueBootstrapToken(ctx,now);if err!=nil{t.Fatal(err)}
 bodyBytes,_:=json.Marshal(map[string]string{"token":raw,"username":"admin","password":"valid administrator password"})
 body:=string(bodyBytes)
 if w:=req("POST","http","",body);w.Code!=http.StatusUpgradeRequired{t.Fatal("HTTP setup",w.Code)}
 if w:=req("POST","https","https://evil.test",body);w.Code!=http.StatusForbidden{t.Fatal("cross origin",w.Code)}
 w:=req("GET","https","","");if w.Code!=200||!strings.Contains(w.Body.String(),`"available":true`)||strings.Contains(w.Body.String(),raw){t.Fatal("setup status",w.Code)}
 if w=req("POST","https","https://localhost",body);w.Code!=204{t.Fatal("setup failed",w.Code,w.Body.String())}
 c,err:=db.CredentialByName(ctx,"admin");if err!=nil||!security.VerifyPassword([]byte("valid administrator password"),c.PasswordHash){t.Fatal("administrator missing",err)}
 if w=req("POST","https","https://localhost",body);w.Code!=403{t.Fatal("reuse",w.Code)}
}
