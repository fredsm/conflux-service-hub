package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestHybridCDNDelivery(t *testing.T) {
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "db")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "local.txt"), []byte("local"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "denied")); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Error("unexpected forwarded metadata")
		}
		w.Header().Set("Set-Cookie", "private=secret")
		switch r.URL.Path {
		case "/remote/cached.txt", "/remote/private.txt", "/remote/vary.txt":
			w.Header().Del("Set-Cookie")
			switch r.URL.Path {
			case "/remote/private.txt":
				w.Header().Set("Cache-Control", "no-store")
			case "/remote/vary.txt":
				w.Header().Set("Vary", "Accept")
			default:
				w.Header().Set("Cache-Control", "public, max-age=60")
			}
			http.ServeContent(w, r, "cached.txt", time.Unix(1700000000, 0), strings.NewReader("cached-remote"))
		case "/remote/data.txt", "/remote/local.txt":
			w.Header().Set("ETag", `"origin-1"`)
			http.ServeContent(w, r, "data.txt", time.Unix(1700000000, 0), strings.NewReader("0123456789abcdef"))
		case "/remote/malformed":
			w.Header().Set("Content-Range", "bytes 0-2/16")
			w.WriteHeader(206)
			_, _ = w.Write([]byte("012"))
		case "/remote/redirect":
			http.Redirect(w, r, "https://example.com/private", 302)
		case "/remote/forbidden":
			w.WriteHeader(403)
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()
	a, err := OpenWithStorageRoots(ctx, db, vault.DefaultKeyDir(db), nil, []string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	now := time.Now()
	if err = a.Store.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	cred, err := a.Store.CredentialByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	actor := store.SessionActor{UserID: cred.UserID, TokenHash: []byte("session-hash")}
	if _, err = a.Store.CompleteLogin(ctx, cred, "session", actor.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	root := connectivity.Definition{ID: "maps-root", Name: "Maps", Kind: connectivity.StorageKind, Configuration: connectivity.Configuration{Storage: &connectivity.Storage{Root: dir}}}
	upstream := connectivity.Definition{ID: "maps-origin", Name: "Origin", Kind: connectivity.UpstreamKind, Configuration: connectivity.Configuration{Upstream: &connectivity.Upstream{Origin: origin.URL, AllowPlainHTTP: true, AllowLoopback: true, AllowedCIDRs: []string{"127.0.0.1/32"}}}}
	for _, item := range []connectivity.Definition{root, upstream} {
		if _, err = a.Store.PutConnectivity(ctx, actor, item, 0, now); err != nil {
			t.Fatal(err)
		}
	}
	def := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "hybrid", Name: "Hybrid", Type: flux.CDNType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{root.ID, upstream.ID}, Settings: json.RawMessage(`{"sources":[{"kind":"local","resource_id":"maps-root"},{"kind":"remote","resource_id":"maps-origin","prefix":"remote"}],"fallback_on_not_found":true,"max_response_bytes":1024}`)}
	rec, err := a.Orchestrator.Apply(ctx, def, 0)
	if err != nil {
		t.Fatal(err)
	}
	route := connectivity.Route{FluxID: def.ID, PathPrefix: "/maps", Action: "read"}
	request := func(method, name string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/maps/"+name, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req = req.WithContext(runtime.WithAdmittedRoute(req.Context(), route))
		w := httptest.NewRecorder()
		if !a.Orchestrator.DispatchHTTP(def.ID, rec.Revision, w, req) {
			t.Fatal("dispatch unavailable")
		}
		return w
	}
	w := request("GET", "local.txt", nil)
	if w.Code != 200 || w.Body.String() != "local" || hits.Load() != 0 {
		t.Fatalf("local precedence %d %s %d", w.Code, w.Body, hits.Load())
	}
	w = request("GET", "denied", nil)
	if w.Code != 404 || hits.Load() != 0 {
		t.Fatalf("denial must not fall back %d %d", w.Code, hits.Load())
	}
	sources := a.Orchestrator.HTTPMetrics(def.ID).Counters.CDNSources
	if len(sources) != 2 || sources[0].ResourceID != root.ID || sources[0].Attempts != 2 || sources[0].Completed != 1 || sources[0].Failures != 1 || sources[0].Misses != 0 || sources[1].Attempts != 0 {
		t.Fatalf("source denial accounting: %+v", sources)
	}
	w = request("GET", "data.txt?ignored=1", map[string]string{"Authorization": "Bearer client", "Cookie": "client=secret", "X-Forwarded-For": "10.0.0.1"})
	tag := w.Header().Get("ETag")
	if w.Code != 200 || w.Body.String() != "0123456789abcdef" || tag == "" || tag == `"origin-1"` || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("remote %d %s %v", w.Code, w.Body, w.Header())
	}
	for _, tc := range []struct {
		method, name string
		headers      map[string]string
		status       int
		body         string
	}{
		{"HEAD", "data.txt", nil, 200, ""},
		{"GET", "data.txt", map[string]string{"Range": "bytes=2-5"}, 206, "2345"},
		{"GET", "data.txt", map[string]string{"Range": "bytes=-4"}, 206, "cdef"},
		{"GET", "data.txt", map[string]string{"Range": "bytes=99-"}, 416, ""},
		{"GET", "data.txt", map[string]string{"Range": "bytes=0-1,4-5"}, 400, ""},
		{"GET", "data.txt", map[string]string{"If-None-Match": tag}, 304, ""},
		{"GET", "data.txt", map[string]string{"Range": "bytes=0-1", "If-Range": tag}, 206, "01"},
		{"GET", "data.txt", map[string]string{"If-Match": `"other"`}, 412, ""},
		{"GET", "malformed", map[string]string{"Range": "bytes=2-5"}, 502, ""},
		{"GET", "redirect", nil, 502, ""},
		{"GET", "forbidden", nil, 502, ""},
		{"GET", "missing", nil, 404, ""},
	} {
		w = request(tc.method, tc.name, tc.headers)
		if w.Code != tc.status || tc.status < 400 && w.Body.String() != tc.body || w.Header().Get("Location") != "" {
			t.Fatalf("%+v: %d %s", tc, w.Code, w.Body)
		}
	}
	sources = a.Orchestrator.HTTPMetrics(def.ID).Counters.CDNSources
	if sources[0].Misses != sources[1].Attempts || sources[1].Misses != 1 || sources[1].Completed == 0 || sources[1].Failures == 0 {
		t.Fatalf("source fallback accounting: %+v", sources)
	}
	prior := hits.Load()
	upstream.Name = "Changed"
	if _, err = a.Store.PutConnectivity(ctx, actor, upstream, 1, now); err != nil {
		t.Fatal(err)
	}
	w = request("GET", "local.txt", nil)
	if w.Code != 503 || hits.Load() != prior {
		t.Fatalf("source fencing %d", w.Code)
	}
	// Same hybrid Flux with a pinned whole-object cache. A prior source is
	// always checked before a remote cache hit.
	policy := connectivity.Definition{ID: "maps-cache", Name: "Cache", Kind: connectivity.CachePolicyKind, Configuration: connectivity.Configuration{CachePolicy: &connectivity.CachePolicy{Mode: connectivity.CacheMemory, MaxBytes: 4096, MaxObjectBytes: 1024, DefaultTTLSeconds: 60, MaxTTLSeconds: 120}}}
	if _, err = a.Store.PutConnectivity(ctx, actor, policy, 0, now); err != nil {
		t.Fatal(err)
	}
	def.ResourceRefs = append(def.ResourceRefs, policy.ID)
	def.Settings = json.RawMessage(`{"sources":[{"kind":"local","resource_id":"maps-root"},{"kind":"remote","resource_id":"maps-origin","prefix":"remote"}],"fallback_on_not_found":true,"cache_policy_id":"maps-cache","max_response_bytes":1024}`)
	rec, err = a.Orchestrator.Apply(ctx, def, rec.Revision)
	if err != nil {
		t.Fatal(err)
	}
	prior = hits.Load()
	for i := 0; i < 2; i++ {
		w = request("GET", "cached.txt", nil)
		if w.Code != 200 || w.Body.String() != "cached-remote" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("remote cache %d %s", w.Code, w.Body)
		}
	}
	if hits.Load() != prior+1 {
		t.Fatal("remote cache did not reuse complete object")
	}
	w = request("GET", "cached.txt", map[string]string{"Range": "bytes=0-2"})
	if w.Code != 206 || w.Body.String() != "cac" || hits.Load() != prior+2 {
		t.Fatal("range must bypass whole-object cache")
	}
	w = request("GET", "cached.txt", map[string]string{"If-Modified-Since": time.Unix(1700000000, 0).UTC().Format(http.TimeFormat)})
	if w.Code != 200 || hits.Load() != prior+3 {
		t.Fatal("hybrid conditional request must bypass cache")
	}
	for _, name := range []string{"private.txt", "vary.txt", "data.txt"} {
		n := hits.Load()
		for i := 0; i < 2; i++ {
			w = request("GET", name, nil)
			if w.Code != 200 {
				t.Fatalf("bypass %s %d", name, w.Code)
			}
		}
		if hits.Load() != n+2 {
			t.Fatalf("ineligible origin cached: %s", name)
		}
	}
	if err = os.WriteFile(filepath.Join(dir, "cached.txt"), []byte("local-new"), 0600); err != nil {
		t.Fatal(err)
	}
	prior = hits.Load()
	for i := 0; i < 2; i++ {
		w = request("GET", "cached.txt", nil)
		if w.Code != 200 || w.Body.String() != "local-new" {
			t.Fatal("remote cache overrode local file")
		}
	}
	if err = os.WriteFile(filepath.Join(dir, "cached.txt"), []byte("local-updated"), 0600); err != nil {
		t.Fatal(err)
	}
	w = request("GET", "cached.txt", nil)
	if w.Code != 200 || w.Body.String() != "local-updated" || hits.Load() != prior {
		t.Fatal("local version did not fence cache")
	}
	metrics := a.Orchestrator.HTTPMetrics(def.ID)
	if !metrics.Available || metrics.Counters.CacheHits != 2 || metrics.Counters.CacheStores < 3 {
		t.Fatalf("cache metrics %+v", metrics.Counters)
	}
	policy.Name = "Edited cache"
	if _, err = a.Store.PutConnectivity(ctx, actor, policy, 1, now); err != nil {
		t.Fatal(err)
	}
	w = request("GET", "cached.txt", nil)
	if w.Code != 503 {
		t.Fatal("cache policy edit did not fence existing instance")
	}
}

func TestCDNSegmentsRevalidationAndPurge(t *testing.T) {
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "db")
	dir := t.TempDir()
	const segment = 65536
	content := strings.Repeat("A", segment) + strings.Repeat("B", segment) + strings.Repeat("C", segment)
	if err := os.WriteFile(filepath.Join(dir, "local.bin"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	var heads, gets, smallGets atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/small.txt" {
			if r.Method == "GET" {
				smallGets.Add(1)
			}
			w.Header().Set("ETag", `"small-v1"`)
			w.Header().Set("Cache-Control", "public, max-age=2")
			http.ServeContent(w, r, "small.txt", time.Unix(1700000000, 0), strings.NewReader("small"))
			return
		}
		if r.URL.Path != "/large.bin" {
			http.NotFound(w, r)
			return
		}
		if r.Method == "HEAD" {
			heads.Add(1)
		} else {
			gets.Add(1)
		}
		w.Header().Set("ETag", `"large-v1"`)
		w.Header().Set("Cache-Control", "public, max-age=60")
		http.ServeContent(w, r, "large.bin", time.Unix(1700000000, 0), strings.NewReader(content))
	}))
	defer origin.Close()
	a, err := OpenWithStorageRoots(ctx, db, vault.DefaultKeyDir(db), nil, []string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	now := time.Now()
	if err = a.Store.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	cred, err := a.Store.CredentialByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	actor := store.SessionActor{UserID: cred.UserID, TokenHash: []byte("session-hash")}
	if _, err = a.Store.CompleteLogin(ctx, cred, "session", actor.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	root := connectivity.Definition{ID: "segment-root", Name: "Root", Kind: connectivity.StorageKind, Configuration: connectivity.Configuration{Storage: &connectivity.Storage{Root: dir}}}
	upstream := connectivity.Definition{ID: "segment-origin", Name: "Origin", Kind: connectivity.UpstreamKind, Configuration: connectivity.Configuration{Upstream: &connectivity.Upstream{Origin: origin.URL, AllowPlainHTTP: true, AllowLoopback: true, AllowedCIDRs: []string{"127.0.0.1/32"}}}}
	policy := connectivity.Definition{ID: "segment-cache", Name: "Segments", Kind: connectivity.CachePolicyKind, Configuration: connectivity.Configuration{CachePolicy: &connectivity.CachePolicy{Mode: connectivity.CacheDisk, MaxBytes: 1 << 20, MaxObjectBytes: segment, DefaultTTLSeconds: 60, MaxTTLSeconds: 120, CacheRanges: true, SegmentBytes: segment}}}
	for _, item := range []connectivity.Definition{root, upstream, policy} {
		if _, err = a.Store.PutConnectivity(ctx, actor, item, 0, now); err != nil {
			t.Fatal(err)
		}
	}
	def := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "segments", Name: "Segments", Type: flux.CDNType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{root.ID, upstream.ID, policy.ID}, Settings: json.RawMessage(`{"sources":[{"kind":"local","resource_id":"segment-root"},{"kind":"remote","resource_id":"segment-origin"}],"fallback_on_not_found":true,"cache_policy_id":"segment-cache","max_response_bytes":131072}`)}
	rec, err := a.Orchestrator.Apply(ctx, def, 0)
	if err != nil {
		t.Fatal(err)
	}
	route := connectivity.Route{FluxID: def.ID, PathPrefix: "/segments", Action: "read"}
	request := func(name, rng string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/segments/"+name, nil)
		if rng != "" {
			req.Header.Set("Range", rng)
		}
		req = req.WithContext(runtime.WithAdmittedRoute(req.Context(), route))
		w := httptest.NewRecorder()
		if !a.Orchestrator.DispatchHTTP(def.ID, rec.Revision, w, req) {
			t.Fatal("dispatch unavailable")
		}
		return w
	}
	for _, name := range []string{"large.bin", "local.bin"} {
		w := request(name, "bytes=65530-65541")
		if w.Code != 206 || w.Body.String() != "AAAAAABBBBBB" || w.Header().Get("Content-Range") != "bytes 65530-65541/196608" {
			t.Fatalf("%s %d %q %v", name, w.Code, w.Body, w.Header())
		}
		w = request(name, "bytes=65535-65538")
		if w.Code != 206 || w.Body.String() != "ABBB" {
			t.Fatalf("overlap %s %d %q", name, w.Code, w.Body)
		}
	}
	if heads.Load() != 1 || gets.Load() != 2 {
		t.Fatalf("origin calls HEAD %d GET %d", heads.Load(), gets.Load())
	}
	w := request("small.txt", "")
	if w.Code != 200 || w.Body.String() != "small" {
		t.Fatal("small origin")
	}
	time.Sleep(2200 * time.Millisecond)
	w = request("small.txt", "")
	if w.Code != 200 || w.Body.String() != "small" || smallGets.Load() != 1 {
		t.Fatalf("strong HEAD revalidation failed %d %d", w.Code, smallGets.Load())
	}
	metrics := a.Orchestrator.HTTPMetrics(def.ID)
	if !metrics.Available || metrics.Counters.CacheRangeHits != 2 || metrics.Counters.CacheRangeFills != 4 || metrics.Counters.CacheRevalidations != 1 {
		t.Fatalf("metrics %+v", metrics.Counters)
	}
	if err = a.Orchestrator.PurgeCDNCache(ctx, actor, def.ID, rec.Revision+1, time.Now()); err == nil {
		t.Fatal("stale revision purge")
	}
	if err = a.Orchestrator.PurgeCDNCache(ctx, actor, def.ID, rec.Revision, time.Now()); err != nil {
		t.Fatal(err)
	}
	if m := a.Orchestrator.HTTPMetrics(def.ID); m.Counters.CacheEntries != 0 || m.Counters.CacheReservedBytes != 0 || m.Counters.CachePurges != 1 {
		t.Fatalf("purge %+v", m.Counters)
	}
	w = request("large.bin", "bytes=65535-65538")
	if w.Code != 206 || w.Body.String() != "ABBB" || heads.Load() != 2 || gets.Load() != 4 {
		t.Fatalf("post-purge %d %d %d", w.Code, heads.Load(), gets.Load())
	}
}

func TestLocalCDNDelivery(t *testing.T) {
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "db")
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "regional"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "regional", "small.txt"), []byte("0123456789abcdef"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "regional", "world.pmtiles"))
	if err != nil {
		t.Fatal(err)
	}
	const off = int64(5) << 30
	if _, err = f.WriteAt([]byte("tile"), off); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("/etc/passwd", filepath.Join(dir, "regional", "escape")); err != nil {
		t.Fatal(err)
	}
	open := func() *App {
		a, err := OpenWithStorageRoots(ctx, db, vault.DefaultKeyDir(db), nil, []string{dir}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := open()
	defer func() {
		if a != nil {
			a.Close()
		}
	}()
	now := time.Unix(1700000000, 0)
	if err = a.Store.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	cred, err := a.Store.CredentialByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	actor := store.SessionActor{UserID: cred.UserID, TokenHash: []byte("session-hash")}
	if _, err = a.Store.CompleteLogin(ctx, cred, "session", actor.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	root := connectivity.Definition{ID: "maps-root", Name: "Maps", Kind: connectivity.StorageKind, Configuration: connectivity.Configuration{Storage: &connectivity.Storage{Root: dir}}}
	if _, err = a.Store.PutConnectivity(ctx, actor, root, 0, now); err != nil {
		t.Fatal(err)
	}
	if status, err := a.CheckStorage(ctx, root.ID); err != nil || !status.Available {
		t.Fatalf("status %+v %v", status, err)
	}
	def := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "maps", Name: "Maps", Type: flux.CDNType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{root.ID}, Settings: json.RawMessage(`{"sources":[{"kind":"local","resource_id":"maps-root","prefix":"regional"}],"max_response_bytes":1024}`)}
	rec, err := a.Orchestrator.Apply(ctx, def, 0)
	if err != nil {
		t.Fatal(err)
	}
	route := connectivity.Route{FluxID: def.ID, PathPrefix: "/maps", Action: "read"}
	request := func(method, name string, header map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/maps/"+name, nil)
		for k, v := range header {
			req.Header.Set(k, v)
		}
		req = req.WithContext(runtime.WithAdmittedRoute(req.Context(), route))
		w := httptest.NewRecorder()
		if !a.Orchestrator.DispatchHTTP(def.ID, rec.Revision, w, req) {
			t.Fatal("runtime dispatch unavailable")
		}
		return w
	}
	w := request("GET", "small.txt", nil)
	if w.Code != 200 || w.Body.String() != "0123456789abcdef" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Accept-Ranges") != "bytes" || !strings.HasPrefix(w.Header().Get("ETag"), "W/") {
		t.Fatalf("GET %d %q %v", w.Code, w.Body, w.Header())
	}
	tag := w.Header().Get("ETag")
	mod := w.Header().Get("Last-Modified")
	for _, tc := range []struct {
		rangeValue, body string
		status           int
	}{{"bytes=2-5", "2345", 206}, {"bytes=-4", "cdef", 206}, {"bytes=14-", "ef", 206}, {"bytes=99-", "", 416}} {
		w = request("GET", "small.txt", map[string]string{"Range": tc.rangeValue})
		if w.Code != tc.status || tc.status == 206 && w.Body.String() != tc.body {
			t.Fatalf("%s %d %s", tc.rangeValue, w.Code, w.Body)
		}
	}
	w = request("GET", "small.txt", map[string]string{"Range": "bytes=0-1,4-5"})
	if w.Code != 206 || !strings.HasPrefix(w.Header().Get("Content-Type"), "multipart/byteranges") || !strings.Contains(w.Body.String(), "bytes 4-5/16") {
		t.Fatalf("multipart %d %s", w.Code, w.Body)
	}
	w = request("GET", "small.txt", map[string]string{"If-None-Match": tag})
	if w.Code != 304 || w.Body.Len() != 0 {
		t.Fatalf("conditional %d", w.Code)
	}
	w = request("GET", "small.txt", map[string]string{"If-Range": mod, "Range": "bytes=0-1"})
	if w.Code != 206 {
		t.Fatalf("date If-Range %d", w.Code)
	}
	w = request("GET", "small.txt", map[string]string{"If-Range": tag, "Range": "bytes=0-1"})
	if w.Code != 200 {
		t.Fatalf("weak If-Range %d", w.Code)
	}
	w = request("HEAD", "world.pmtiles", nil)
	if w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Content-Length") != "5368709124" {
		t.Fatalf("HEAD %d %s", w.Code, w.Header().Get("Content-Length"))
	}
	w = request("GET", "world.pmtiles", map[string]string{"Range": "bytes=5368709120-5368709123"})
	if w.Code != 206 || w.Body.String() != "tile" {
		t.Fatalf("large range %d %s", w.Code, w.Body)
	}
	w = request("GET", "world.pmtiles", nil)
	if w.Code != 413 || w.Body.Len() > 128 {
		t.Fatalf("limit %d %s", w.Code, w.Body)
	}
	w = request("GET", "escape", nil)
	if w.Code != 404 {
		t.Fatalf("unsafe object %d", w.Code)
	}
	w = request(http.MethodPost, "small.txt", nil)
	if w.Code != 405 {
		t.Fatalf("write %d", w.Code)
	}
	// A storage edit immediately fences new transfers on the old revision.
	root.Name = "Updated maps"
	if _, err = a.Store.PutConnectivity(ctx, actor, root, 1, now); err != nil {
		t.Fatal(err)
	}
	if w = request("GET", "small.txt", nil); w.Code != 503 {
		t.Fatalf("stale root %d", w.Code)
	}
	rec, err = a.Orchestrator.Apply(ctx, def, rec.Revision)
	if err != nil {
		t.Fatal(err)
	}
	if w = request("GET", "small.txt", nil); w.Code != 200 {
		t.Fatalf("reapply %d", w.Code)
	}
	if err = a.Close(); err != nil {
		t.Fatal(err)
	}
	a = nil
	a = open()
	if w = request("GET", "small.txt", nil); w.Code != 200 {
		t.Fatalf("restore %d", w.Code)
	}
	view := a.Orchestrator.HTTPMetrics(def.ID)
	if !view.Available || view.Counters.Completed != 1 || view.Counters.Active != 0 {
		t.Fatalf("metrics %+v", view)
	}
}
