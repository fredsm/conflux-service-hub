// Package management owns the HTTP management plane, separate from service listeners.
package management

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/schema"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

//go:embed index.html auth.js web
var ui embed.FS

type Authenticate func(*http.Request) (security.Principal, bool)

func Handler(version string) http.Handler { return HandlerWithDatabase(version, nil) }
func HandlerWithDatabase(version string, health func(context.Context) error) http.Handler {
	return HandlerWithCore(version, health, flux.Library, nil)
}

func HandlerWithCore(version string, health func(context.Context) error, catalog func() []flux.Capability, list func(context.Context) ([]orchestrator.View,error), journals ...*diagnostics.Journal) http.Handler {
	return HandlerWithSecurity(version, health, catalog, list, nil, nil, journals...)
}

// HandlerWithSecurity denies requests unless both authentication and a specific
// permission are provided. HandlerWithCore installs neither; production
// uses HandlerWithHumanSecurity.
func HandlerWithSecurity(version string, health func(context.Context) error, catalog func() []flux.Capability, list func(context.Context) ([]orchestrator.View,error), authenticate Authenticate, authorize security.Authorizer, journals ...*diagnostics.Journal) http.Handler {
	return managementHandler(version,health,catalog,list,authenticate,authorize,nil,journals...)
}

func HandlerWithHumanSecurity(version string, health func(context.Context)error, catalog func()[]flux.Capability,list func(context.Context)([]orchestrator.View,error), h *HumanAuth,journals ...*diagnostics.Journal)http.Handler{
	if h==nil{return HandlerWithCore(version,health,catalog,list,journals...)}
	return managementHandler(version,health,catalog,list,h.Authenticate,h.db,h,journals...)
}

func managementHandler(version string, health func(context.Context)error, catalog func()[]flux.Capability,list func(context.Context)([]orchestrator.View,error),authenticate Authenticate,authorize security.Authorizer,h *HumanAuth,journals ...*diagnostics.Journal)http.Handler{
	mux := http.NewServeMux()
	protect := func(permission security.Permission, fn http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if authenticate == nil {
				writeError(w,r,http.StatusUnauthorized,"authentication_required")
				return
			}
			p, ok := authenticate(r)
			if !ok || !p.Valid() {
				writeError(w,r,http.StatusUnauthorized,"authentication_required")
				return
			}
			if permission!="" && (authorize == nil || !authorize.Allow(r.Context(), p, permission)) {
				if h!=nil && h.db.AuditDenied(r.Context(),p.ID,"permission."+string(permission),h.now())!=nil{
					writeError(w,r,503,"security_store_unavailable");return
				}
				writeError(w,r,http.StatusForbidden,"permission_denied")
				return
			}
			// Central browser mutation fence, including future registered routes.
 if h!=nil&&r.Method!=http.MethodGet&&r.Method!=http.MethodHead&&!csrf(w,r){return}
 fn(w,r.WithContext(security.WithPrincipal(r.Context(),p)))
		}
	}
	if h!=nil{h.register(mux,protect);h.registerUpdates(mux,protect);h.registerClients(mux,protect);h.registerVault(mux,protect);h.registerCertificateManager(mux,protect);h.registerFlux(mux,protect);h.registerConnectivity(mux,protect);h.registerPipelines(mux,protect);h.registerSoftware(mux,protect);h.registerBlueprints(mux,protect);h.registerObservability(mux,protect,health)}
	read:=func(resource string,permission security.Permission,fn http.HandlerFunc)http.HandlerFunc{
		human:=protect(permission,fn)
		if h==nil{return human}
		return h.machineRead(resource,human,fn)
	}
	if h!=nil {registerDiagnosticHistory(mux,protect,journals)}
 mux.HandleFunc("GET /management/v1/events", read("management:events",security.EventsRead, func(w http.ResponseWriter,r *http.Request) {
		if len(journals)==0 || journals[0]==nil {writeError(w,r,503,"events_unavailable");return}
		writeJSON(w,journals[0].Snapshot())
	}))
	mux.HandleFunc("GET /management/v1/fluxes", read("management:fluxes",security.FluxRead,func(w http.ResponseWriter,r *http.Request) {
		if list==nil {writeError(w,r,503,"registry_unavailable");return}
		views,err:=list(r.Context())
		if err!=nil {writeError(w,r,503,"registry_unavailable");return}
		// Runtime detail text is not a public contract; external runtime
		// adapters may eventually return sensitive errors or payloads.
		safe:=append(make([]orchestrator.View,0,len(views)),views...)
		for i:=range safe{safe[i].Observed.Detail=""}
		writeJSON(w,safe)
	}))
	mux.HandleFunc("GET /healthz", healthEndpoint(health))
	mux.HandleFunc("GET /management/v1/system", read("management:system",security.SystemRead,func(w http.ResponseWriter,r *http.Request) {
		database := "unavailable"
		if health != nil && health(r.Context()) == nil { database = "ready" }
		writeJSON(w,map[string]string{"name":"CONFLUX","version":version,"mode":"management","database":database,"connection":connectionStatus(r)})
	}))
	mux.HandleFunc("GET /management/v1/library", read("management:library",security.LibraryRead,func(w http.ResponseWriter,r *http.Request) {
		if catalog == nil {writeError(w,r,503,"library_unavailable");return}
		writeJSON(w,catalog())
	}))
	mux.HandleFunc("GET /{$}",func(w http.ResponseWriter,r *http.Request) {
		b,err:=ui.ReadFile("index.html")
		if err!=nil {writeError(w,r,500,"ui_unavailable");return}
		w.Header().Set("Content-Type","text/html; charset=utf-8")
		_,_=w.Write(b)
	})
	mux.HandleFunc("GET /auth.js",func(w http.ResponseWriter,r *http.Request){
		b,err:=ui.ReadFile("auth.js");if err!=nil{writeError(w,r,500,"ui_unavailable");return}
		w.Header().Set("Content-Type","text/javascript; charset=utf-8");_,_=w.Write(b)
	})
 for _,asset:=range []struct{name,contentType string}{{"react.js","text/javascript; charset=utf-8"},{"react-dom.js","text/javascript; charset=utf-8"},{"app.js","text/javascript; charset=utf-8"},{"connectivity.js","text/javascript; charset=utf-8"},{"pipelines.js","text/javascript; charset=utf-8"},{"file-services.js","text/javascript; charset=utf-8"},{"workers.js","text/javascript; charset=utf-8"},{"software.js","text/javascript; charset=utf-8"},{"network-services.js","text/javascript; charset=utf-8"},{"orchestration.js","text/javascript; charset=utf-8"},{"operations.js","text/javascript; charset=utf-8"},{"style.css","text/css; charset=utf-8"},{"react.LICENSE.txt","text/plain; charset=utf-8"},{"react-dom.LICENSE.txt","text/plain; charset=utf-8"}}{
  mux.HandleFunc("GET /ui/"+asset.name,func(w http.ResponseWriter,r *http.Request){
   b,e:=ui.ReadFile("web/"+asset.name);if e!=nil{writeError(w,r,503,"ui_unavailable");return};w.Header().Set("Content-Type",asset.contentType);_,_=w.Write(b)
  })
 }
 return middleware(mux)
}

// ProbeHandler is served only by the separate loopback updater listener.
func ProbeHandler(version string, health func(context.Context) error) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz",healthEndpoint(health))
	mux.HandleFunc("GET /internal/ready",func(w http.ResponseWriter,r *http.Request) {
		if health == nil || health(r.Context()) != nil {writeError(w,r,503,"not_ready");return}
		writeJSON(w,map[string]any{"status":"ok","version":version,"database_schema":schema.Current})
	})
	return middleware(mux)
}

func healthEndpoint(health func(context.Context) error) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		if health==nil || health(r.Context())!=nil {
			w.Header().Set("Content-Type","application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			writeJSON(w,map[string]string{"status":"unavailable"})
			return
		}
		writeJSON(w,map[string]string{"status":"ok"})
	}
}

func middleware(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
		w.Header().Set("X-Content-Type-Options","nosniff")
		w.Header().Set("X-Frame-Options","DENY")
		w.Header().Set("Cache-Control","no-store")
		w.Header().Set("Content-Security-Policy","default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		w.Header().Set("Referrer-Policy","no-referrer")
		if secureRequest(r) {w.Header().Set("Strict-Transport-Security","max-age=31536000")}
		var id [16]byte
		if _,err:=rand.Read(id[:]);err!=nil {writeError(w,r,503,"request_unavailable");return}
		w.Header().Set("X-Request-ID",hex.EncodeToString(id[:]))
		r.Body=http.MaxBytesReader(w,r.Body,1<<20)
		_,route:=mux.Handler(r)
  timeout:=10*time.Second
  if route=="GET /management/v1/software/distribution/{id}" {timeout=4*time.Minute}
  if route=="POST /management/v1/git-repositories/{id}/refresh" {timeout=50*time.Second}
  ctx,cancel:=context.WithTimeout(r.Context(),timeout)
		defer cancel()
		r=r.WithContext(ctx)
		_,pattern:=mux.Handler(r)
		if pattern=="" {
			// Preserve ServeMux's method/Allow handling, but use the stable
			// error envelope instead of exposing unstructured error text.
			methods:=[]string{"GET","POST","PUT","PATCH","DELETE"}
			for _,method:=range methods {
				probe:=r.Clone(ctx);probe.Method=method
				if _,p:=mux.Handler(probe);p!="" {
					allow:=method;if method=="GET"{allow="GET, HEAD"}
					w.Header().Set("Allow",allow)
					writeError(w,r,405,"method_not_allowed");return
				}
			}
			writeError(w,r,404,"not_found");return
		}
		mux.ServeHTTP(w,r)
	})
}

func writeError(w http.ResponseWriter,r *http.Request,status int,code string) {
	w.Header().Set("Content-Type","application/json")
	w.WriteHeader(status)
	writeJSON(w,map[string]any{"error":map[string]string{"code":code,"request_id":w.Header().Get("X-Request-ID")}})
}
func writeJSON(w http.ResponseWriter,value any) {
	w.Header().Set("Content-Type","application/json")
	_ = json.NewEncoder(w).Encode(value)
}
