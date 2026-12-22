package management

import (
	"github.com/fredsm/conflux-service-hub/internal/security"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBrowserCredentialAmbiguity(t *testing.T) {
	raw, e := security.RandomToken()
	if e != nil {
		t.Fatal(e)
	}
	newRequest := func() *http.Request {
		r := httptest.NewRequest("POST", "https://conflux.test/management/v1/auth/logout", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: raw})
		r.Header.Set("Origin", "https://conflux.test")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("X-CSRF-Token", security.CSRFToken(raw))
		return r
	}
	if !csrf(httptest.NewRecorder(), newRequest()) {
		t.Fatal("valid request rejected")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
	}{
		{"duplicate cookie", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookie, Value: raw}) }},
		{"duplicate proof", func(r *http.Request) { r.Header.Add("X-CSRF-Token", security.CSRFToken(raw)) }},
		{"duplicate site", func(r *http.Request) { r.Header.Add("Sec-Fetch-Site", "cross-site") }},
		{"combined site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin, cross-site") }},
		{"unknown site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "invalid") }},
		{"duplicate origin", func(r *http.Request) { r.Header.Add("Origin", "https://conflux.test") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRequest()
			tc.mutate(r)
			w := httptest.NewRecorder()
			if csrf(w, r) || w.Code != 403 {
				t.Fatalf("ambiguous mutation accepted: %d", w.Code)
			}
		})
	}
	// Non-browser clients need not fabricate Fetch Metadata or Origin.
	r := newRequest()
	r.Header.Del("Sec-Fetch-Site")
	r.Header.Del("Origin")
	if !csrf(httptest.NewRecorder(), r) {
		t.Fatal("valid CLI mutation rejected")
	}
}
func TestDirectIngressAndProxyIdentityHeaders(t *testing.T) {
	direct, e := NewIngress("direct-https", "127.0.0.1:8443", "cert", "key", "", "")
	if e != nil {
		t.Fatal(e)
	}
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true; w.WriteHeader(204) })
	w := httptest.NewRecorder()
	direct.Wrap(next).ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/", nil))
	if called || w.Code != 426 {
		t.Fatal("direct HTTPS accepted plaintext")
	}
	w = httptest.NewRecorder()
	direct.Wrap(next).ServeHTTP(w, httptest.NewRequest("GET", "https://localhost/", nil))
	if !called || w.Code != 204 {
		t.Fatal("direct HTTPS rejected")
	}
	proxy, e := NewIngress("trusted-proxy", "10.0.0.6:8443", "", "", "10.0.0.5", "conflux.test")
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("GET", "http://conflux.test/", nil)
	r.RemoteAddr = "10.0.0.5:1234"
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Client-Cert", "untrusted")
	r.Header.Set("X-Original-URL", "/private")
	r.Header.Set("Forwarded", "for=untrusted")
	r.Header.Set("X-Real-IP", "untrusted")
	w = httptest.NewRecorder()
	proxy.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !secureRequest(r) {
			t.Fatal("verified TLS assertion lost")
		}
		for _, name := range []string{"X-Forwarded-Client-Cert", "X-Forwarded-Proto", "X-Original-URL", "Forwarded", "X-Real-IP"} {
			if len(r.Header.Values(name)) != 0 {
				t.Errorf("untrusted assertion survived: %s", name)
			}
		}
		w.WriteHeader(204)
	})).ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatal(w.Code)
	}
}
