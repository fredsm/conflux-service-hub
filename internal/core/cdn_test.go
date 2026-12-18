package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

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
