//go:build linux

package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/testutil"
	"github.com/fredsm/conflux-service-hub/internal/vault"
	"github.com/quic-go/quic-go/http3"
)

// Use a fresh test process with a test-only system trust bundle. The CDN
// intentionally bypasses cache for a custom trust/credential profile;
// weakening that policy or changing the host's CA store is not necessary.
func TestHTTP3PreviewCDN(t *testing.T) {
	const pkiEnv = "CONFLUX_TEST_HTTP3_CDN_PKI"
	pki := os.Getenv(pkiEnv)
	if pki == "" {
		dir := t.TempDir()
		now := time.Now().Truncate(time.Second)
		ca := testutil.NewCA(t, now, "CDN preview fixture")
		cert, key := ca.Issue(t, now, x509.ExtKeyUsageServerAuth, "127.0.0.1", now.Add(time.Hour))
		for name, value := range map[string]string{"ca.pem": ca.PEM, "cert.pem": cert, "key.pem": key} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
		empty := filepath.Join(dir, "empty")
		if err := os.Mkdir(empty, 0700); err != nil {
			t.Fatal(err)
		}
		bin, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "-test.run=^TestHTTP3PreviewCDN$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), pkiEnv+"="+dir, "SSL_CERT_FILE="+filepath.Join(dir, "ca.pem"), "SSL_CERT_DIR="+empty)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated CDN fixture: %v\n%s", err, out)
		}
		t.Logf("%s", out)
		return
	}
	testNativeCDN(t, pki)
}

func testNativeCDN(t *testing.T, pki string) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	now := time.Now().Truncate(time.Second)
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(pki, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	ca, cert, key := read("ca.pem"), read("cert.pem"), read("key.pem")
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca)) {
		t.Fatal("fixture CA")
	}
	dir := t.TempDir()
	missingMount := t.TempDir()
	mounted := os.Getenv("CONFLUX_TEST_HTTP3_CDN_MOUNT")
	approved := []string{dir, missingMount}
	if mounted != "" {
		approved = append(approved, mounted)
	}
	const seg = 65536
	large := strings.Repeat("A", seg) + strings.Repeat("B", seg) + strings.Repeat("C", seg)
	write := func(root, name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(dir, "local.txt", "local")
	write(dir, "local.bin", large)
	write(dir, "stream.bin", strings.Repeat("s", 384<<10))
	write(missingMount, "mounted.txt", "must not leak")
	if mounted != "" {
		write(mounted, "mounted.txt", "mounted")
	}
	if err = os.Symlink("/etc/passwd", filepath.Join(dir, "denied.txt")); err != nil {
		t.Fatal(err)
	}
	sparse, err := os.Create(filepath.Join(dir, "world.pmtiles"))
	if err != nil {
		t.Fatal(err)
	}
	const offset = int64(5) << 30
	if _, err = sparse.WriteAt([]byte("tile"), offset); err != nil {
		sparse.Close()
		t.Fatal(err)
	}
	if err = sparse.Close(); err != nil {
		t.Fatal(err)
	}

	// One fixture serves the same origin over TCP and native HTTP/3. Counts
	// distinguish both transports and prove a cache hit causes no fetch.
	var mu sync.Mutex
	hits := map[string]int{}
	count := func(proto int, method, path string) int {
		mu.Lock()
		defer mu.Unlock()
		return hits[fmt.Sprintf("%d:%s:%s", proto, method, path)]
	}
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[fmt.Sprintf("%d:%s:%s", r.ProtoMajor, r.Method, r.URL.Path)]++
		mu.Unlock()
		if r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Error("untrusted metadata reached origin")
			w.WriteHeader(400)
			return
		}
		var data string
		switch r.URL.Path {
		case "/whole.txt", "/reverse.txt":
			data = "cached-object"
		case "/fresh.txt":
			data = "revalidate"
		case "/remote.pmtiles", "/large.bin":
			data = large
		case "/private.txt":
			data = "private"
		case "/vary.txt":
			data = "vary"
		case "/classic.txt":
			data = "tcp-origin"
		case "/custom.txt":
			data = "custom-trust"
		case "/denied.txt", "/local.txt":
			data = "fallback-must-not-see"
		case "/bad-range":
			w.Header().Set("Content-Range", "bytes 0-2/16")
			w.WriteHeader(206)
			_, _ = io.WriteString(w, "012")
			return
		case "/redirect":
			http.Redirect(w, r, "https://example.invalid/secret", 302)
			return
		case "/forbidden":
			w.WriteHeader(403)
			return
		default:
			http.NotFound(w, r)
			return
		}
		cacheControl := "public, max-age=60"
		switch r.URL.Path {
		case "/fresh.txt":
			cacheControl = "public, max-age=2"
		case "/private.txt":
			cacheControl = "no-store"
		case "/vary.txt":
			w.Header().Set("Vary", "Accept")
		}
		w.Header().Set("Cache-Control", cacheControl)
		w.Header().Set("ETag", `"origin-v1"`)
		http.ServeContent(w, r, filepath.Base(r.URL.Path), time.Unix(1700000000, 0), strings.NewReader(data))
	})
	tcpOrigin := httptest.NewUnstartedServer(originHandler)
	tcpOrigin.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	tcpOrigin.StartTLS()
	defer tcpOrigin.Close()
	udpOrigin, err := net.ListenPacket("udp4", tcpOrigin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udpOrigin.Close()
	h3Origin := &http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}, Handler: originHandler}
	defer h3Origin.Close()
	go func() { _ = h3Origin.Serve(udpOrigin) }()

	db := filepath.Join(t.TempDir(), "db")
	app, err := OpenWithStorageRoots(ctx, db, vault.DefaultKeyDir(db), nil, approved, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := app.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err = app.Store.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	cred, err := app.Store.CredentialByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	actor := store.SessionActor{UserID: cred.UserID, TokenHash: []byte("cdn-session")}
	if _, err = app.Store.CompleteLogin(ctx, cred, "session", actor.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	create := func(id, kind string, raw []byte) {
		t.Helper()
		defer clear(raw)
		if _, err := app.Vault.Create(ctx, actor, store.VaultCreate{ID: id, Type: kind, Name: id, Value: raw}, now); err != nil {
			t.Fatal(err)
		}
	}
	create("cdn-ca", "certificate", testutil.StringJSON(t, ca))
	create("cdn-keypair", "tls-keypair", testutil.PairJSON(t, cert, key))
	put := func(d connectivity.Definition, rev int64) {
		t.Helper()
		if _, err := app.Vault.PutConnectivity(ctx, actor, d, rev, now); err != nil {
			t.Fatalf("put %s: %v", d.ID, err)
		}
	}
	put(connectivity.Definition{ID: "cdn-trust", Name: "Trust", Kind: connectivity.TrustKind, Configuration: connectivity.Configuration{Trust: &connectivity.TrustProfile{Mode: "custom", Authorities: []connectivity.VaultVersionRef{{Ref: "vault://cdn-ca", Version: 1}}}}}, 0)
	put(connectivity.Definition{ID: "cdn-cert", Name: "Certificate", Kind: connectivity.CertificateKind, Configuration: connectivity.Configuration{Certificate: &connectivity.CertificateProfile{Material: connectivity.VaultVersionRef{Ref: "vault://cdn-keypair", Version: 1}, TrustProfileID: "cdn-trust", Usage: "server", Names: []string{"127.0.0.1"}}}}, 0)
	storageDef := func(id, path, backend string) connectivity.Definition {
		return connectivity.Definition{ID: id, Name: id, Kind: connectivity.StorageKind, Configuration: connectivity.Configuration{Storage: &connectivity.Storage{Root: path, Backend: backend}}}
	}
	local := storageDef("local-root", dir, connectivity.StorageLocal)
	put(local, 0)
	put(storageDef("missing-mount", missingMount, connectivity.StorageMounted), 0)
	if mounted != "" {
		put(storageDef("live-mount", mounted, connectivity.StorageMounted), 0)
	}
	originDef := func(id string) connectivity.Definition {
		return connectivity.Definition{ID: id, Name: id, Kind: connectivity.UpstreamKind, Configuration: connectivity.Configuration{Upstream: &connectivity.Upstream{Origin: tcpOrigin.URL, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowLoopback: true}}}
	}
	put(originDef("h3-origin"), 0)
	put(originDef("tcp-origin"), 0)
	custom := originDef("custom-origin")
	custom.Upstream.TrustProfileID = "cdn-trust"
	put(custom, 0)
	put(connectivity.Definition{ID: "disk-cache", Name: "Cache", Kind: connectivity.CachePolicyKind, Configuration: connectivity.Configuration{CachePolicy: &connectivity.CachePolicy{Mode: connectivity.CacheDisk, MaxBytes: 2 << 20, MaxObjectBytes: seg, DefaultTTLSeconds: 60, MaxTTLSeconds: 120, CacheRanges: true, SegmentBytes: seg}}}, 0)

	// Both listener protocols share one authenticated runtime instance.
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reserved.Addr().String()
	reserved.Close()
	if err = app.Plane.EnableHTTP3Preview("cdn-edge="+address, nil); err != nil {
		t.Fatal(err)
	}
	if err = app.Plane.EnableHTTP3UpstreamPreview("h3-origin=require-h3,custom-origin=require-h3"); err != nil {
		t.Fatal(err)
	}
	put(connectivity.Definition{ID: "cdn-edge", Name: "CDN edge", Kind: connectivity.ListenerKind, Configuration: connectivity.Configuration{Listener: &connectivity.Listener{Address: address, Protocol: "https", Enabled: true, CertificateProfileID: "cdn-cert"}}}, 0)
	apply := func(id, settings string, refs []string) {
		t.Helper()
		d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: id, Name: id, Type: flux.CDNType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: refs, Settings: json.RawMessage(settings)}
		if _, err := app.Orchestrator.Apply(ctx, d, 0); err != nil {
			t.Fatalf("apply %s: %v", id, err)
		}
		put(connectivity.Definition{ID: id + "-route", Name: id, Kind: connectivity.RouteKind, Configuration: connectivity.Configuration{Route: &connectivity.Route{ListenerID: "cdn-edge", Host: "127.0.0.1", PathPrefix: "/" + id, FluxID: id, Action: "read"}}}, 0)
	}
	apply("maps", `{"sources":[{"kind":"local","resource_id":"local-root"},{"kind":"remote","resource_id":"h3-origin"}],"fallback_on_not_found":true,"cache_policy_id":"disk-cache","max_response_bytes":524288}`, []string{"local-root", "h3-origin", "disk-cache"})
	apply("classic", `{"sources":[{"kind":"remote","resource_id":"tcp-origin"}],"max_response_bytes":524288}`, []string{"tcp-origin"})
	apply("missing", `{"sources":[{"kind":"mounted","resource_id":"missing-mount"},{"kind":"remote","resource_id":"h3-origin"}],"fallback_on_not_found":true,"max_response_bytes":524288}`, []string{"missing-mount", "h3-origin"})
	apply("custom", `{"sources":[{"kind":"remote","resource_id":"custom-origin"}],"cache_policy_id":"disk-cache","max_response_bytes":524288}`, []string{"custom-origin", "disk-cache"})
	ids := []string{"maps", "classic", "missing", "custom"}
	if mounted != "" {
		apply("mounted", `{"sources":[{"kind":"mounted","resource_id":"live-mount"}],"max_response_bytes":524288}`, []string{"live-mount"})
		ids = append(ids, "mounted")
	}
	identity, err := app.Store.CreateClient(ctx, actor, "cdn-reader", "CDN reader", "", now)
	if err != nil {
		t.Fatal(err)
	}
	on := true
	if _, err = app.Store.UpdateClient(ctx, actor, identity.ID, store.ClientUpdate{Enabled: &on}, now); err != nil {
		t.Fatal(err)
	}
	var scopes []security.Scope
	var rules []security.Rule
	for _, id := range ids {
		scope := security.Scope{Resource: "flux:" + id, Action: "read"}
		scopes = append(scopes, scope)
		rules = append(rules, security.Rule{Effect: "allow", Scope: scope})
	}
	issued, err := app.Store.IssueClientCredential(ctx, actor, identity.ID, "reader", scopes, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = app.Store.PutPolicy(ctx, actor, "cdn-policy", store.PolicyChange{ClientID: identity.ID, Enabled: true, PolicyDefinition: security.PolicyDefinition{Name: "CDN reader", Rules: rules}}, now); err != nil {
		t.Fatal(err)
	}
	if err = app.Plane.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if status, ok := app.Plane.Status("cdn-edge"); !ok || status.State != "running" || status.HTTPTransport != string(connectivity.HTTPIngressDual) {
		t.Fatalf("listener not ready %+v", status)
	}

	tcpTr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DisableCompression: true}
	defer tcpTr.CloseIdleConnections()
	h3Tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DisableCompression: true}
	defer h3Tr.Close()
	tcpClient := &http.Client{Transport: tcpTr, Timeout: 12 * time.Second}
	h3Client := &http.Client{Transport: h3Tr, Timeout: 12 * time.Second}
	base := "https://" + address
	request := func(cl *http.Client, method, path string, headers map[string]string, body io.Reader, auth bool) (int, http.Header, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if auth {
			r.Header.Set("Authorization", "Bearer "+issued.Token)
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		resp, err := cl.Do(r)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		wantProto := 1
		if cl == h3Client {
			wantProto = 3
		}
		if resp.ProtoMajor != wantProto || resp.Header.Get("Alt-Svc") != "" {
			t.Fatalf("unexpected transport %s", resp.Proto)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return resp.StatusCode, resp.Header, b
	}
	check := func(cl *http.Client, method, path string, headers map[string]string, want int, body string) http.Header {
		t.Helper()
		code, h, b := request(cl, method, path, headers, nil, true)
		if code != want || (want < 400 && string(b) != body) {
			t.Fatalf("%s %s: status=%d bytes=%d want=%d/%d", method, path, code, len(b), want, len(body))
		}
		if want < 400 && h.Get("Cache-Control") != "no-store" {
			t.Fatal("unsafe downstream cache header", h)
		}
		return h
	}
	// 14P: actual local read, large sparse offset, local stream, conditional,
	// rejection and missing mount fence over both protocols.
	for _, cl := range []*http.Client{tcpClient, h3Client} {
		tag := check(cl, "GET", "/maps/local.txt", nil, 200, "local").Get("ETag")
		if tag == "" {
			t.Fatal("missing local validator")
		}
		check(cl, "GET", "/maps/local.txt", map[string]string{"If-None-Match": tag}, 304, "")
		h := check(cl, "HEAD", "/maps/world.pmtiles", nil, 200, "")
		if h.Get("Content-Length") != "5368709124" {
			t.Fatal("incorrect HEAD size", h)
		}
		h = check(cl, "GET", "/maps/world.pmtiles", map[string]string{"Range": "bytes=5368709120-5368709123"}, 206, "tile")
		if h.Get("Content-Range") != "bytes 5368709120-5368709123/5368709124" {
			t.Fatal(h)
		}
		check(cl, "GET", "/maps/world.pmtiles", nil, 413, "")
		check(cl, "GET", "/maps/stream.bin", nil, 200, strings.Repeat("s", 384<<10))
		check(cl, "GET", "/maps/denied.txt", nil, 404, "")
		check(cl, "GET", "/missing/mounted.txt", nil, 503, "")
		if mounted != "" {
			check(cl, "GET", "/mounted/mounted.txt", nil, 200, "mounted")
		}
	}
	if count(3, "GET", "/denied.txt") != 0 || count(3, "GET", "/mounted.txt") != 0 || count(3, "GET", "/local.txt") != 0 {
		t.Fatal("local denial/missing mount fell back")
	}
	code, _, _ := request(h3Client, "GET", "/maps/local.txt", nil, nil, false)
	if code != 401 {
		t.Fatal("unauthenticated", code)
	}
	code, _, _ = request(h3Client, "GET", "/maps/unwanted", nil, strings.NewReader("x"), true)
	if code != 400 {
		t.Fatal("body not rejected", code)
	}
	code, _, _ = request(h3Client, "GET", "/maps/unwanted", nil, io.LimitReader(strings.NewReader("x"), 1), true)
	if code != 400 {
		t.Fatal("unknown-length body not rejected", code)
	}
	if count(3, "GET", "/unwanted") != 0 {
		t.Fatal("body reached origin")
	}

	// 14Q and R: selected origin transport is independent of inbound
	// transport; whole and range cache entries are shared across clients.
	check(h3Client, "GET", "/classic/classic.txt", nil, 200, "tcp-origin")
	if count(1, "GET", "/classic.txt") != 1 || count(3, "GET", "/classic.txt") != 0 {
		t.Fatal("unselected upstream changed")
	}
	tag := check(tcpClient, "GET", "/maps/whole.txt", nil, 200, "cached-object").Get("ETag")
	if got := check(h3Client, "GET", "/maps/whole.txt", nil, 200, "cached-object").Get("ETag"); got == "" || got != tag {
		t.Fatal("transport changed validator")
	}
	check(h3Client, "GET", "/maps/reverse.txt", nil, 200, "cached-object")
	check(tcpClient, "GET", "/maps/reverse.txt", nil, 200, "cached-object")
	for _, p := range []string{"/whole.txt", "/reverse.txt"} {
		if count(3, "GET", p) != 1 || count(1, "GET", p) != 0 {
			t.Fatalf("duplicated cache or fallback: %s", p)
		}
	}
	for _, p := range []string{"remote.pmtiles", "local.bin"} {
		h := check(h3Client, "GET", "/maps/"+p, map[string]string{"Range": "bytes=65530-65541"}, 206, "AAAAAABBBBBB")
		if h.Get("Content-Range") != "bytes 65530-65541/196608" {
			t.Fatal(h)
		}
		check(tcpClient, "GET", "/maps/"+p, map[string]string{"Range": "bytes=65535-65538"}, 206, "ABBB")
	}
	if count(3, "HEAD", "/remote.pmtiles") != 1 || count(3, "GET", "/remote.pmtiles") != 2 {
		t.Fatal("remote range cache did not reuse segments")
	}
	check(h3Client, "GET", "/maps/large.bin", nil, 200, large)
	check(tcpClient, "GET", "/custom/custom.txt", nil, 200, "custom-trust")
	check(h3Client, "GET", "/custom/custom.txt", nil, 200, "custom-trust")
	if count(3, "GET", "/custom.txt") != 2 {
		t.Fatal("custom trust origin cached")
	}
	h := check(h3Client, "HEAD", "/maps/remote.pmtiles", nil, 200, "")
	if h.Get("Content-Length") != "196608" {
		t.Fatal("remote HEAD metadata", h)
	}
	for _, p := range []string{"private.txt", "vary.txt"} {
		want := strings.TrimSuffix(p, ".txt")
		check(tcpClient, "GET", "/maps/"+p, nil, 200, want)
		check(h3Client, "GET", "/maps/"+p, nil, 200, want)
		if count(3, "GET", "/"+p) != 2 {
			t.Fatal("ineligible origin cached", p)
		}
	}
	check(h3Client, "GET", "/maps/fresh.txt", nil, 200, "revalidate")
	time.Sleep(2200 * time.Millisecond)
	check(tcpClient, "GET", "/maps/fresh.txt", nil, 200, "revalidate")
	if count(3, "GET", "/fresh.txt") != 1 || count(3, "HEAD", "/fresh.txt") != 1 {
		t.Fatal("HEAD revalidation failed")
	}
	check(h3Client, "GET", "/maps/bad-range", map[string]string{"Range": "bytes=2-5"}, 502, "")
	check(h3Client, "GET", "/maps/redirect", nil, 502, "")
	check(h3Client, "GET", "/maps/forbidden", nil, 502, "")
	check(h3Client, "GET", "/maps/not-found", nil, 404, "")
	metrics := app.Orchestrator.HTTPMetrics("maps").Counters
	if metrics.CacheHits < 2 || metrics.CacheRangeHits < 2 || metrics.CacheRangeFills < 4 || metrics.CacheRevalidations < 1 {
		t.Fatalf("cache counters %+v", metrics)
	}
	diag := app.Plane.Diagnostics().Upstream
	if diag.HTTP3Responses == 0 || diag.HTTP3Reused == 0 || diag.HTTP3Fallbacks != 0 {
		t.Fatal("upstream transport counters", diag)
	}
	// A source revision edit must fence cache hits on both transports.
	local.Name = "Changed local"
	put(local, 1)
	check(tcpClient, "GET", "/maps/whole.txt", nil, 503, "")
	check(h3Client, "GET", "/maps/whole.txt", nil, 503, "")
}
