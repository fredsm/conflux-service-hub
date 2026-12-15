// Package management exposes the read-only bootstrap management surface.
package management

import (
	"embed"
	"context"
	"encoding/json"
	"net/http"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/diagnostics"
)

//go:embed index.html
var ui embed.FS

func Handler(version string) http.Handler {
	return HandlerWithDatabase(version, nil)
}

func HandlerWithDatabase(version string, health func(context.Context) error) http.Handler {
	return HandlerWithCore(version,health,flux.Library,nil)
}

func HandlerWithCore(version string, health func(context.Context) error, catalog func() []flux.Capability, list func(context.Context)([]orchestrator.View,error), journals ...*diagnostics.Journal) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /management/v1/events",func(w http.ResponseWriter,r *http.Request){
		if len(journals)==0 || journals[0]==nil {http.Error(w,"events unavailable",http.StatusServiceUnavailable);return}
		writeJSON(w,journals[0].Snapshot())
	})
	mux.HandleFunc("GET /management/v1/fluxes",func(w http.ResponseWriter,r *http.Request){
		if list==nil {http.Error(w,"registry unavailable",http.StatusServiceUnavailable);return}
		views,err:=list(r.Context())
		if err!=nil {http.Error(w,"registry unavailable",http.StatusServiceUnavailable);return}
		writeJSON(w,views)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if health != nil && health(r.Context()) != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			writeJSON(w, map[string]string{"status":"unavailable"})
			return
		}
		writeJSON(w, map[string]string{"status":"ok"})
	})
	mux.HandleFunc("GET /management/v1/system", func(w http.ResponseWriter, r *http.Request) {
		database := "not initialized"
		if health != nil {
			database = "ready"
			if health(r.Context()) != nil { database = "unavailable" }
		}
		writeJSON(w, map[string]string{"name":"CONFLUX","version":version,"mode":"bootstrap","database":database})
	})
	mux.HandleFunc("GET /management/v1/library", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, catalog())
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		b, err := ui.ReadFile("index.html")
		if err != nil { http.Error(w, "UI unavailable", 500); return }
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
		mux.ServeHTTP(w,r)
	})
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
