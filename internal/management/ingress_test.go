package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func TestIngressConfiguration(t *testing.T) {
	for _, tc := range []struct{mode,listen,cert,key,peers,host string; good bool}{
		{"","127.0.0.1:8443","","","","",true},
		{"","10.0.0.6:8443","","","","",false},
		{"","127.0.0.1:8443","","","10.0.0.5","conflux.test",false},
		{"direct-https","10.0.0.6:8443","","","","",false},
		{"direct-https","10.0.0.6:8443","cert","key","","",true},
		{"trusted-proxy","0.0.0.0:8443","","","10.0.0.5","conflux.test",false},
		{"trusted-proxy","10.0.0.6:8443","","","","conflux.test",false},
		{"trusted-proxy","10.0.0.6:8443","","","10.0.0.0/24","conflux.test",false},
		{"trusted-proxy","10.0.0.6:8443","","","10.0.0.5","https://conflux.test",false},
		{"trusted-proxy","10.0.0.6:8443","","","10.0.0.5/32","conflux.test",true},
		{"trusted-proxy","10.0.0.6:8443","cert","key","10.0.0.5","conflux.test",true},
		{"trusted-proxy","10.0.0.6:8443","cert","","10.0.0.5","conflux.test",false},
	} {
		_, err := NewIngress(tc.mode,tc.listen,tc.cert,tc.key,tc.peers,tc.host)
		if (err == nil) != tc.good { t.Errorf("%+v: %v",tc,err) }
	}
}

func TestTrustedProxyHumanSession(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(),"db"))
	if err != nil { t.Fatal(err) }; defer db.Close()
	hash, err := security.HashPassword([]byte("test administrator password"))
	if err != nil { t.Fatal(err) }
	if err = db.BootstrapAdmin(ctx,"admin-id","admin",hash); err != nil { t.Fatal(err) }
	auth, err := NewHumanAuth(db)
	if err != nil { t.Fatal(err) }
	backend := HandlerWithHumanSecurity("test",db.Health,flux.Library,nil,auth)
	p, err := NewIngress("trusted-proxy","10.0.0.6:8443","","","10.0.0.5","conflux.test")
	if err != nil { t.Fatal(err) }
	handler := p.Wrap(backend)
	const login = `{"username":"admin","password":"test administrator password"}`
	call := func(h http.Handler, method,path,body,peer,host string,proto []string,origin,proof,xfh string,c *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method,"http://"+host+path,strings.NewReader(body))
		r.RemoteAddr = peer+":1234"
		for _, v := range proto { r.Header.Add("X-Forwarded-Proto",v) }
		r.Header.Set("X-Forwarded-For","10.0.0.5")
		if xfh != "" { r.Header.Set("X-Forwarded-Host",xfh) }
		if body != "" { r.Header.Set("Content-Type","application/json") }
		if origin != "" { r.Header.Set("Origin",origin) }
		if proof != "" { r.Header.Set("X-CSRF-Token",proof) }
		if c != nil { r.AddCookie(c) }
		w := httptest.NewRecorder(); h.ServeHTTP(w,r); return w
	}
	const route = "/management/v1/auth/login"
	https := []string{"https"}
	for _, tc := range []struct{h http.Handler; peer,host,xfh string; proto []string; want int}{
		{backend,"10.0.0.5","conflux.test","",https,426},
		{handler,"10.0.0.9","conflux.test","",https,403},
		{handler,"10.0.0.5","conflux.test","",nil,426},
		{handler,"10.0.0.5","conflux.test","",[]string{"http"},426},
		{handler,"10.0.0.5","conflux.test","",[]string{"https","https"},426},
		{handler,"10.0.0.5","conflux.test","",[]string{"https,http"},426},
		{handler,"10.0.0.5","evil.test","conflux.test",https,403},
		{handler,"10.0.0.5","conflux.test","evil.test",https,403},
	} {
		w:=call(tc.h,"POST",route,login,tc.peer,tc.host,tc.proto,"","",tc.xfh,nil)
		if w.Code!=tc.want {t.Fatalf("rejection %+v: %d, want %d",tc,w.Code,tc.want)}
	}
	w := call(handler,"POST",route,login,"10.0.0.5","conflux.test",https,"https://conflux.test","","",nil)
	if w.Code != 200 { t.Fatalf("proxy login: %d %s",w.Code,w.Body.String()) }
	cookies := w.Result().Cookies()
	if len(cookies)!=1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite!=http.SameSiteStrictMode || cookies[0].Domain!="" { t.Fatal("invalid session cookie") }
	if w.Header().Get("Strict-Transport-Security")=="" {t.Fatal("missing HSTS")}
	var response struct{CSRF string `json:"csrf_token"`}
	if err=json.Unmarshal(w.Body.Bytes(),&response);err!=nil||response.CSRF=="" {t.Fatal("missing CSRF")}
	c:=cookies[0]
	w=call(handler,"GET","/management/v1/system","","10.0.0.5","conflux.test",https,"","","",c)
	if w.Code!=200 || !strings.Contains(w.Body.String(),"HTTPS · Trusted reverse proxy") {t.Fatalf("proxy session or connection label: %d %s",w.Code,w.Body.String())}
	w=call(handler,"GET","/management/v1/system","","10.0.0.9","conflux.test",https,"","","",c)
	if w.Code!=403 {t.Fatal("untrusted proxy reused session")}
	w=call(handler,"POST","/management/v1/auth/logout","","10.0.0.5","conflux.test",https,"https://evil.test",response.CSRF,"",c)
	if w.Code!=403 {t.Fatal("cross-origin logout accepted")}
	w=call(handler,"POST","/management/v1/auth/logout","","10.0.0.5","conflux.test",https,"https://conflux.test","","",c)
	if w.Code!=403 {t.Fatal("missing CSRF accepted")}
	w=call(handler,"POST","/management/v1/auth/logout","","10.0.0.5","conflux.test",https,"https://conflux.test",response.CSRF,"",c)
	if w.Code!=204 {t.Fatalf("logout failed: %d",w.Code)}
}

func TestConsoleStylesheetPolicy(t *testing.T) {
	h:=Handler("test")
	w:=httptest.NewRecorder()
	h.ServeHTTP(w,httptest.NewRequest("GET","/",nil))
	if !strings.Contains(w.Header().Get("Content-Security-Policy"),"style-src 'self' 'unsafe-inline';") {t.Fatal("same-origin CSS blocked or style policy weakened")}
	w=httptest.NewRecorder()
	h.ServeHTTP(w,httptest.NewRequest("GET","/ui/style.css",nil))
	if w.Code!=200 || !strings.HasPrefix(w.Header().Get("Content-Type"),"text/css") || !strings.Contains(w.Body.String(),".sidebar") {t.Fatal("stylesheet missing")}
}
