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
	"path/filepath"
 "runtime"
 "sync"
	"strings"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/testutil"
	"github.com/quic-go/quic-go/http3"
)

func TestHTTP3PreviewHTTPServices(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	now := time.Now().Truncate(time.Second)
	authority := testutil.NewCA(t, now, "HTTP service fixture")
	ca := authority.PEM
	cert, key := authority.Issue(t, now, x509.ExtKeyUsageServerAuth, "127.0.0.1", now.Add(time.Hour))
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca)) {
		t.Fatal("CA")
	}
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Conflux-Client") != "" || r.Header.Get("Cookie") != "" {
			t.Error("identity leaked")
			w.WriteHeader(400)
			return
		}
		raw, e := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if e != nil {
			t.Error(e)
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/relay":
			if string(raw) != `{"upstream":42}` || r.Header.Get("Authorization") != "Bearer relay-origin-token" || r.ProtoMajor != 3 {
				t.Errorf("relay mismatch: %s HTTP/%d", raw, r.ProtoMajor)
				w.WriteHeader(400)
				return
			}
			io.WriteString(w, `{"answer":42}`)
		default:
			if r.Header.Get("Authorization") != "" {
				t.Error("gateway credentials leaked")
				w.WriteHeader(400)
				return
			}
			if r.Method == "POST" {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Write(raw)
				return
			}
			fmt.Fprintf(w, "%d:%s", r.ProtoMajor, r.URL.Path)
		}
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
	app, err := Open(ctx, db)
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
	actor := store.SessionActor{UserID: cred.UserID, TokenHash: []byte("http-services-session")}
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
	create("http-services-ca", "certificate", testutil.StringJSON(t, ca))
	create("http-services-keypair", "tls-keypair", testutil.PairJSON(t, cert, key))
	put := func(d connectivity.Definition, rev int64) {
		t.Helper()
		if _, err := app.Vault.PutConnectivity(ctx, actor, d, rev, now); err != nil {
			t.Fatalf("put %s: %v", d.ID, err)
		}
	}
	put(connectivity.Definition{ID: "http-services-trust", Name: "Trust", Kind: connectivity.TrustKind, Configuration: connectivity.Configuration{Trust: &connectivity.TrustProfile{Mode: "custom", Authorities: []connectivity.VaultVersionRef{{Ref: "vault://http-services-ca", Version: 1}}}}}, 0)
	put(connectivity.Definition{ID: "http-services-cert", Name: "Certificate", Kind: connectivity.CertificateKind, Configuration: connectivity.Configuration{Certificate: &connectivity.CertificateProfile{Material: connectivity.VaultVersionRef{Ref: "vault://http-services-keypair", Version: 1}, TrustProfileID: "http-services-trust", Usage: "server", Names: []string{"127.0.0.1"}}}}, 0)

	origin := func(id string) {
		put(connectivity.Definition{ID: id, Name: id, Kind: connectivity.UpstreamKind, Configuration: connectivity.Configuration{Upstream: &connectivity.Upstream{Origin: tcpOrigin.URL, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowLoopback: true, TrustProfileID: "http-services-trust"}}}, 0)
	}
	origin("h3-origin")
	origin("tcp-origin")
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reserved.Addr().String()
	reserved.Close()
	if err = app.Plane.EnableHTTP3Preview("service-edge="+address, nil); err != nil {
		t.Fatal(err)
	}
	if err = app.Plane.EnableHTTP3UpstreamPreview("h3-origin=require-h3"); err != nil {
		t.Fatal(err)
	}
	put(connectivity.Definition{ID: "service-edge", Name: "Service edge", Kind: connectivity.ListenerKind, Configuration: connectivity.Configuration{Listener: &connectivity.Listener{Address: address, Protocol: "https", Enabled: true, CertificateProfileID: "http-services-cert"}}}, 0)
	publish := func(id string, dir processing.Direction, from, to string) uint64 {
		t.Helper()
		d := processing.Definition{APIVersion: processing.APIVersion, ID: id, Name: id, Directions: []processing.Direction{dir}, InputFormat: processing.JSON, OutputFormat: processing.JSON, Limits: processing.Limits{InputBytes: 1024, IntermediateBytes: 1024, OutputBytes: 1024, DurationMillis: 1000}, Steps: []processing.Step{{ID: "map", Operation: "json-map", Mapping: &processing.MappingConfig{Mode: "construct", Rules: []processing.MappingRule{{Action: "copy", From: &from, Path: &to}}}}}}
		draft, e := app.Store.SavePipelineDraft(ctx, d, 0, "")
		if e != nil {
			t.Fatal(e)
		}
		p, e := app.Store.PublishPipeline(ctx, id, draft.Token)
		if e != nil {
			t.Fatal(e)
		}
		return p.Revision
	}
	rq := publish("request-map", processing.Request, "/input", "/upstream")
	rs := publish("response-map", processing.Response, "/answer", "/result")
	direct := publish("direct-map", processing.Direct, "/input", "/result")
	secret, err := app.Vault.Create(ctx, actor, store.VaultCreate{ID: "relay-token", Name: "Relay token", Type: "api-token", Value: json.RawMessage(`"relay-origin-token"`)}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = app.Vault.SetGrant(ctx, actor, secret.ID, "relay", true, now); err != nil {
		t.Fatal(err)
	}
	defs := []flux.Definition{
		{ID: "proxy", Type: flux.HTTPProxyType, ResourceRefs: []string{"h3-origin"}, Settings: json.RawMessage(`{"upstream_id":"h3-origin","methods":["GET","POST"],"streaming":true,"max_request_bytes":524288,"max_response_bytes":524288}`)},
		{ID: "classic", Type: flux.HTTPProxyType, ResourceRefs: []string{"tcp-origin"}, Settings: json.RawMessage(`{"upstream_id":"tcp-origin"}`)},
		{ID: "relay", Type: flux.APIRelayType, ResourceRefs: []string{"h3-origin"}, SecretRefs: []string{"vault://relay-token"}, RequestPipeline: "request-map", RequestPipelineRevision: rq, ResponsePipeline: "response-map", ResponsePipelineRevision: rs, Settings: json.RawMessage(`{"upstream_id":"h3-origin","methods":["POST"],"upstream_path":"/relay","auth_mode":"bearer","auth_ref":"vault://relay-token"}`)},
		{ID: "direct", Type: flux.TransformType, RequestPipeline: "direct-map", RequestPipelineRevision: direct, Settings: json.RawMessage(`{"mode":"process","methods":["POST"]}`)},
		{ID: "static", Type: flux.DirectHandlerType, Settings: json.RawMessage(`{"mode":"static","methods":["GET","HEAD"],"static_format":"json","static_body":"{}"}`)},
	}
	var scopes []security.Scope
	var rules []security.Rule
	for _, d := range defs {
		d.APIVersion = "conflux/v1alpha1"
		d.Name = d.ID
		d.Runtime = flux.Embedded
		d.Enabled = true
		if _, err = app.Orchestrator.Apply(ctx, d, 0); err != nil {
			t.Fatalf("apply %s: %v", d.ID, err)
		}
		put(connectivity.Definition{ID: d.ID + "-route", Name: d.ID, Kind: connectivity.RouteKind, Configuration: connectivity.Configuration{Route: &connectivity.Route{ListenerID: "service-edge", Host: "127.0.0.1", PathPrefix: "/" + d.ID, FluxID: d.ID, Action: "invoke"}}}, 0)
		scope := security.Scope{Resource: "flux:" + d.ID, Action: "invoke"}
		scopes = append(scopes, scope)
		rules = append(rules, security.Rule{Effect: "allow", Scope: scope})
	}
	if _, err = app.Store.CreateClient(ctx, actor, "reader", "Reader", "", now); err != nil {
		t.Fatal(err)
	}
	enabled := true
	if _, err = app.Store.UpdateClient(ctx, actor, "reader", store.ClientUpdate{Enabled: &enabled}, now); err != nil {
		t.Fatal(err)
	}
	issued, err := app.Store.IssueClientCredential(ctx, actor, "reader", "reader", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = putFixturePolicy(app.Store,ctx, actor, "reader-policy", fixturePolicyChange{ClientID: "reader", Enabled: true, PolicyDefinition: security.PolicyDefinition{Name: "Reader", Rules: rules}}, now); err != nil {
		t.Fatal(err)
	}
	if err = app.Plane.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	tcp := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	defer tcp.CloseIdleConnections()
	quic := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	defer quic.Close()
	for _, tr := range []http.RoundTripper{tcp, quic} {
		client := &http.Client{Transport: tr, Timeout: 15 * time.Second}
		request := func(method, path, body string, auth bool, want int, expected string) {
			t.Helper()
			req, e := http.NewRequestWithContext(ctx, method, "https://"+address+path, strings.NewReader(body))
			if e != nil {
				t.Fatal(e)
			}
			if auth {
				req.Header.Set("Authorization", "Bearer "+issued.Token)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Conflux-Client", "spoof")
			res, e := client.Do(req)
			if e != nil {
				t.Fatal(e)
			}
			defer res.Body.Close()
			raw, e := io.ReadAll(res.Body)
			if e != nil {
				t.Fatal(e)
			}
			proto := 1
			if tr == quic {
				proto = 3
			}
			if res.ProtoMajor != proto || res.StatusCode != want || (want < 400 && string(raw) != expected) {
				t.Fatalf("%s HTTP/%d: status %d length %d want %d/%d", path, res.ProtoMajor, res.StatusCode, len(raw), want, len(expected))
			}
			if proto == 3 && res.Header.Get("Connection") != "" {
				t.Fatal("HTTP/3 connection header")
			}
		}
		request("GET", "/static", "", false, 401, "")
		request("GET", "/static", "", true, 200, "{}")
		request("HEAD", "/static", "", true, 200, "")
		request("GET", "/static", "bad", true, 400, "")
		request("GET", "/proxy/test", "", true, 200, "3:/proxy/test")
		request("GET", "/classic/test", "", true, 200, "1:/classic/test")
		large := strings.Repeat("stream", 32768)
		request("POST", "/proxy/test", large, true, 200, large)
		request("POST", "/relay", `{"input":42}`, true, 200, `{"result":42}`)
		request("POST", "/direct", `{"input":42}`, true, 200, `{"result":42}`)
	}
 // Mixed transport traffic on the same admitted instance. Bound fanout
 // and bytes, use real connections, and verify policy throughout the run.
 var before,after runtime.MemStats
 runtime.ReadMemStats(&before)
 started:=time.Now()
 var wg sync.WaitGroup
 const workers=4
 errs:=make(chan error,workers)
 for i:=0;i<workers;i++{
  wg.Add(1)
  go func(i int){
   defer wg.Done()
   tr:=http.RoundTripper(tcp);proto:=1
   if i%2==1{tr=quic;proto=3}
   cl:=&http.Client{Transport:tr,Timeout:10*time.Second}
   for _,path:=range []string{"/static","/classic/test","/proxy/test","/relay","/direct"}{
    method,body,want:="GET","","{}"
    switch path{
    case "/classic/test":want="1:/classic/test"
    case "/proxy/test":method="POST";body=strings.Repeat("m",32<<10);want=body
    case "/relay","/direct":method="POST";body=`{"input":42}`;want=`{"result":42}`
    }
    req,e:=http.NewRequestWithContext(ctx,method,"https://"+address+path,strings.NewReader(body))
    if e!=nil{errs<-e;return}
    req.Header.Set("Authorization","Bearer "+issued.Token)
    req.Header.Set("Content-Type","application/json")
    resp,e:=cl.Do(req);if e!=nil{errs<-e;return}
    got,e:=io.ReadAll(io.LimitReader(resp.Body,64<<10));resp.Body.Close()
    if e!=nil||resp.StatusCode!=200||resp.ProtoMajor!=proto||string(got)!=want{errs<-fmt.Errorf("mixed worker %d %s status=%d HTTP/%d bytes=%d: %v",i,path,resp.StatusCode,resp.ProtoMajor,len(got),e);return}
   }
  }(i)
 }
 wg.Wait();close(errs)
 for e:=range errs{if e!=nil{t.Fatal(e)}}
 runtime.ReadMemStats(&after)
 diag:=app.Plane.Diagnostics()
 if diag.NetworkResources.PeakBufferBytes>diag.NetworkResources.Limits.BufferBytes||diag.NetworkResources.PeakSessions>diag.NetworkResources.Limits.Sessions||diag.Upstream.HTTP3PeakConnections>16||diag.Upstream.HTTP3StreamsStarted==0{t.Fatalf("mixed-load budgets or cleanup: %+v %+v",diag.NetworkResources,diag.Upstream)}
 t.Logf("mixed TCP/H3: %d exchanges in %s; heap before/after=%d/%d bytes; peak shared budget=%d bytes; peak sessions=%d",workers*5,time.Since(started),before.HeapAlloc,after.HeapAlloc,diag.NetworkResources.PeakBufferBytes,diag.NetworkResources.PeakSessions)
 tcp.CloseIdleConnections();_ = quic.Close()
 shutdown,cancelShutdown:=context.WithTimeout(context.Background(),10*time.Second);defer cancelShutdown()
 if err:=app.Plane.Close(shutdown);err!=nil{t.Fatal(err)}
 drained:=app.Plane.Diagnostics()
 if drained.NetworkResources.ActiveSessions!=0||drained.NetworkResources.ReservedBufferBytes!=0||drained.Upstream.HTTP3ActiveConnections!=0||drained.Upstream.HTTP3ActiveStreams!=0{t.Fatalf("mixed load shutdown leaked reservations: %+v %+v",drained.NetworkResources,drained.Upstream)}
 for _,row:=range drained.Listeners{if row.Counters.QUICActiveConnections!=0||row.Counters.QUICActiveStreams!=0{t.Fatalf("listener drain leaked: %+v",row.Counters)}}

}
