package management

import (
	"encoding/json"
 "context"
 "github.com/fredsm/conflux-service-hub/internal/security"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestBootstrapSecurityHeaders(t *testing.T) {
	h := Handler("test")
	for _, path := range []string{"/", "/healthz", "/management/v1/system", "/management/v1/library", "/missing"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		for _, key := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Cache-Control"} {
			if w.Header().Get(key) == "" {
				t.Errorf("%s missing %s", path, key)
			}
		}
	}
}

func TestBootstrapConcurrentReads(t *testing.T) {
	h := Handler("test")
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/management/v1/system", nil))
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Error(err)
				return
			}
			if w.Code != http.StatusUnauthorized || body["error"] == nil || w.Header().Get("X-Request-ID")=="" {
				t.Errorf("unexpected system response: %d %v", w.Code, body)
			}
		}()
	}
	wg.Wait()
}

func TestBootstrapRejectsUnknownAndMutationRoutes(t *testing.T) {
	h := Handler("test")
	for _, tc := range []struct {
		method string
		path string
		want int
	}{
		{http.MethodGet, "/unknown", http.StatusNotFound},
		{http.MethodPost, "/management/v1/system", http.StatusMethodNotAllowed},
		{http.MethodDelete, "/management/v1/library", http.StatusMethodNotAllowed},
		{http.MethodPut, "/", http.StatusMethodNotAllowed},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
}

type permitSystem struct{}
func (permitSystem) Allow(_ context.Context,p security.Principal,permission security.Permission) bool {
	return p.Kind==security.Human&&p.ID=="test-admin"&&permission==security.SystemRead
}
func TestExplicitPermissionRequired(t *testing.T) {
	auth:=func(r *http.Request)(security.Principal,bool){
		return security.Principal{Kind:security.Kind(r.Header.Get("Test-Kind")),ID:"test-admin"},true
	}
	h:=HandlerWithSecurity("test",func(context.Context)error{return nil},nil,nil,auth,permitSystem{})
	for _,tc:=range []struct{kind,path string;status int}{
		{"human","/management/v1/system",200},
		{"human","/management/v1/library",403},
		{"client","/management/v1/system",403},
		{"flux","/management/v1/system",403},
		{"","/management/v1/system",401},
	}{
		r:=httptest.NewRequest("GET",tc.path,nil);r.Header.Set("Test-Kind",tc.kind)
		w:=httptest.NewRecorder();h.ServeHTTP(w,r)
		if w.Code!=tc.status{t.Fatalf("%+v: %d %s",tc,w.Code,w.Body.String())}
	}
}
