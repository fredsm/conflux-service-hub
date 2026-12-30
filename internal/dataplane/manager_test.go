package dataplane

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
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
 "github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/httpflux"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/testutil"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

type workerAdmissionProbe func(string, uint64, http.ResponseWriter, *http.Request) bool

func (f workerAdmissionProbe) DispatchHTTP(id string, revision uint64, w http.ResponseWriter, r *http.Request) bool {
	return f(id, revision, w, r)
}

type testHTTP struct{}

func (*testHTTP) Start(context.Context) error { return nil }
func (*testHTTP) Stop(context.Context) error  { return nil }
func (*testHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := security.FromContext(r.Context())
	if !ok || p.Kind != security.Client || p.ID != "watch" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Conflux-Principal") != "" || r.Header.Get("X-Conflux-Request-ID")!="" || r.Header.Get("X-Forwarded-For") != "" {
		w.WriteHeader(500)
		return
	}
	_, _ = io.WriteString(w, p.ID)
}
func reserve(t *testing.T) net.Listener {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	return l
}
func freeAddress(t *testing.T) string {
	t.Helper()
	l := reserve(t)
	address := l.Addr().String()
	l.Close()
	return address
}
func checkClosed(t *testing.T, address string) {
	t.Helper()
	c, e := net.DialTimeout("tcp", address, 300*time.Millisecond)
	if e == nil {
		c.Close()
		t.Fatalf("socket %s unexpectedly open", address)
	}
}

func TestLiveListenerRoutingAuthorizationAndRecovery(t *testing.T) {
	testLiveListenerRoutingAuthorizationAndRecovery(t, false)
}
func testLiveListenerRoutingAuthorizationAndRecovery(t *testing.T, independent bool) {
	testHTTPTransports(t, independent, false)
}

func TestHTTP3PreviewRoutingAuthorizationAndRecovery(t *testing.T) {
	testHTTPTransports(t, false, true)
}

func testHTTPTransports(t *testing.T, independent, preview bool) {
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	path := filepath.Join(t.TempDir(), "db")
	s, e := store.Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	v, e := store.OpenVault(ctx, s, vault.NewKeyring(vault.DefaultKeyDir(path)), now)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	cred, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	a := store.SessionActor{UserID: cred.UserID, TokenHash: []byte("admin-session")}
	if _, e = s.CompleteLogin(ctx, cred, "session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	ca := testutil.NewCA(t, now, "Root")
	sc, sk := ca.Issue(t, now, x509.ExtKeyUsageServerAuth, "127.0.0.1", now.Add(time.Hour))
	cc, ck := ca.Issue(t, now, x509.ExtKeyUsageClientAuth, "watch.internal", now.Add(time.Hour))
	create := func(id, kind string, raw []byte) store.VaultRecord {
		t.Helper()
		defer clear(raw)
		r, e := v.Create(ctx, a, store.VaultCreate{ID: id, Type: kind, Name: id, Value: raw}, now)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	create("ca", "certificate", testutil.StringJSON(t, ca.PEM))
	keypair := create("keypair", "tls-keypair", testutil.PairJSON(t, sc, sk))
	put := func(d connectivity.Definition, rev int64) {
		t.Helper()
		if _, e := v.PutConnectivity(ctx, a, d, rev, now); e != nil {
			t.Fatalf("put %s: %v", d.ID, e)
		}
	}
	put(connectivity.Definition{ID: "trust", Name: "Trust", Kind: connectivity.TrustKind, Configuration: connectivity.Configuration{Trust: &connectivity.TrustProfile{Mode: "custom", Authorities: []connectivity.VaultVersionRef{{Ref: "vault://ca", Version: 1}}}}}, 0)
	put(connectivity.Definition{ID: "server-cert", Name: "Cert", Kind: connectivity.CertificateKind, Configuration: connectivity.Configuration{Certificate: &connectivity.CertificateProfile{Material: connectivity.VaultVersionRef{Ref: "vault://keypair", Version: 1}, TrustProfileID: "trust", Usage: "server", Names: []string{"127.0.0.1"}}}}, 0)
	lib := runtime.NewLibrary()
	if e = lib.Register(flux.Capability{ID: "test-handler", Name: "Test handler", Category: "Tests"}, func(flux.Definition) (runtime.Instance, error) { return &testHTTP{}, nil }); e != nil {
		t.Fatal(e)
	}
	orch := orchestrator.New(s, lib)
 if e=orch.Events.ConfigureTracing(true,false);e!=nil{t.Fatal(e)}
 defer orch.Close(ctx)
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "maps", Name: "Maps", Type: "test-handler", Runtime: flux.Embedded, Enabled: true}
	if _, e = orch.Apply(ctx, d, 0); e != nil {
		t.Fatal(e)
	}
	p1, p2 := reserve(t), reserve(t)
	protected := []netip.AddrPort{netip.MustParseAddrPort(p1.Addr().String()), netip.MustParseAddrPort(p2.Addr().String())}
	// Exercise the real TLS listener's synchronous guard without starting a
	// worker in this test. Core's subprocess test covers the actual IPC path.
	probeCredential := make(chan [2]string, 1)
	dispatch := workerAdmissionProbe(func(id string, revision uint64, w http.ResponseWriter, r *http.Request) bool {
		if id != "worker-probe" {
			return orch.DispatchHTTP(id, revision, w, r)
		}
		guard, ok := runtime.AdmittedWorkerHTTP(r.Context(), runtime.HTTPLease{FluxID: id, Revision: revision}, r.Method, r.URL.Path)
		if !ok || r.Header.Get("Authorization") != "" || guard.Recheck(r.Context()) != nil {
			w.WriteHeader(500)
			return true
		}
		var credential [2]string
		select {case credential = <-probeCredential: default: w.WriteHeader(500); return true}
		if err := s.RevokeClientCredential(r.Context(), a, credential[0], credential[1], now); err != nil || guard.Recheck(r.Context()) == nil {
			w.WriteHeader(500)
			return true
		}
		_, _ = io.WriteString(w, "watch")
		return true
	})
	m, e := New(v, dispatch, orch.Events, protected)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { bounded, cancel := context.WithTimeout(ctx, 5*time.Second); defer cancel(); m.Close(bounded) }()

	reconcile := func() {
		t.Helper()
		if e := m.Reconcile(ctx); e != nil {
			t.Fatal(e)
		}
	}
	status := func(id, want, code string) {
		t.Helper()
		st, ok := m.Status(id)
		if !ok || st.State != want || st.Code != code {
			t.Fatalf("status %s: %+v", id, st)
		}
	}
	l := connectivity.Definition{ID: "edge", Name: "Edge", Kind: connectivity.ListenerKind, Configuration: connectivity.Configuration{Listener: &connectivity.Listener{Address: freeAddress(t), Protocol: "https", CertificateProfileID: "server-cert"}}}
	var udpBusy net.PacketConn
	if preview {
		opt := "edge=" + l.Listener.Address
		if e = m.EnableHTTP3Preview(opt, []netip.AddrPort{netip.MustParseAddrPort(l.Listener.Address)}); e == nil {
			t.Fatal("HTTP/3 collided with approved relay")
		}
		if e = m.EnableHTTP3Preview(opt, nil); e != nil { t.Fatal(e) }
		if e = m.EnableIndependentIngress(); e == nil { t.Fatal("preview permitted independent ingress") }
		udpBusy, e = net.ListenPacket("udp4", l.Listener.Address)
		if e != nil { t.Fatal(e) }
		defer udpBusy.Close()
	}
	put(l, 0)
	r := connectivity.Definition{ID: "route", Name: "Maps route", Kind: connectivity.RouteKind, Configuration: connectivity.Configuration{Route: &connectivity.Route{ListenerID: "edge", Host: "127.0.0.1", PathPrefix: "/maps", FluxID: "maps", Action: "read"}}}
	put(r, 0)
	wild := connectivity.Definition{ID: "wild", Name: "Wildcard", Kind: connectivity.RouteKind, Configuration: connectivity.Configuration{Route: &connectivity.Route{ListenerID: "edge", Host: "*", PathPrefix: "/", FluxID: "missing", Action: "read"}}}
	put(wild, 0)
	reconcile()
	status("edge", "disabled", "disabled")
	checkClosed(t, l.Listener.Address)
	l.Listener.Enabled = true
	put(l, 1)
	reconcile()
	if preview {
		status("edge", "failed", "bind_failed")
		checkClosed(t, l.Listener.Address)
		_ = udpBusy.Close()
		st, _ := m.Status("edge")
		if st.RetryAt == nil { t.Fatal("no HTTP/3 retry") }
		time.Sleep(time.Until(*st.RetryAt) + 50*time.Millisecond)
		reconcile()
	}
	status("edge", "running", "ready")
	if preview {
		st, _ := m.Status("edge")
		if st.HTTPTransport != string(connectivity.HTTPIngressDual) || st.Ownership != "embedded" { t.Fatal(st) }
	}
	if independent {
		before, _ := m.Status("edge")
		if before.Ownership != "embedded" || before.OwnerPID != 0 {
			t.Fatal(before)
		}
		if e = m.EnableIndependentIngress(); e != nil {
			t.Fatal(e)
		}
		reconcile()
		status("edge", "running", "ready")
		after, _ := m.Status("edge")
		if after.Ownership != "independent" || after.OwnerPID <= 0 {
			t.Fatal(after)
		}
	}
	// Reserved and externally occupied binds fail independently.
	blocked := connectivity.Definition{ID: "blocked", Name: "Blocked", Kind: connectivity.ListenerKind, Configuration: connectivity.Configuration{Listener: &connectivity.Listener{Address: p1.Addr().String(), Protocol: "http", Enabled: true}}}
	put(blocked, 0)
	busy := reserve(t)
	retry := connectivity.Definition{ID: "retry", Name: "Retry", Kind: connectivity.ListenerKind, Configuration: connectivity.Configuration{Listener: &connectivity.Listener{Address: busy.Addr().String(), Protocol: "http", Enabled: true}}}
	put(retry, 0)
	reconcile()
	status("blocked", "failed", "protected_address")
	status("retry", "failed", "bind_failed")
	status("edge", "running", "ready")
	busy.Close()
	if independent {
		st, _ := m.Status("retry")
		if st.RetryAt == nil || st.OwnerPID != 0 {
			t.Fatal("missing retry fence", st)
		}
		time.Sleep(time.Until(*st.RetryAt) + 50*time.Millisecond)
	}
	reconcile()
	status("retry", "running", "ready")
	resp, e := http.Get("http://" + retry.Listener.Address + "/")
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 426 {
		t.Fatal(resp.StatusCode)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca.PEM)) {
		t.Fatal("CA")
	}
	var h3Clients []*http3.Transport
	newClient := func(pair *tls.Certificate) *http.Client {
		tc := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		if pair != nil {
			tc.Certificates = []tls.Certificate{*pair}
		}
		if preview {
			tc.MinVersion = tls.VersionTLS13
			tr := &http3.Transport{TLSClientConfig: tc}
			h3Clients = append(h3Clients, tr)
			t.Cleanup(func(){ _ = tr.Close() })
			return &http.Client{Transport: tr, Timeout: 8 * time.Second}
		}
		tr := &http.Transport{TLSClientConfig: tc}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 4 * time.Second}
	}
	client := newClient(nil)
	wrong := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "wrong.internal", MinVersion: tls.VersionTLS12}}, Timeout: 4 * time.Second}
	if resp, e := wrong.Get("https://" + l.Listener.Address + "/maps"); e == nil {
		resp.Body.Close()
		t.Fatal("wrong SNI accepted")
	}
	wrong.CloseIdleConnections()
	if preview {
		tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName:"wrong.internal", MinVersion:tls.VersionTLS13}}
		bad := &http.Client{Transport:tr, Timeout:4*time.Second}
		if resp, err := bad.Get("https://"+l.Listener.Address+"/maps"); err == nil {resp.Body.Close(); t.Fatal("HTTP/3 wrong SNI accepted")}
		_ = tr.Close()
	}
	url := "https://" + l.Listener.Address
	check := func(cl *http.Client, method, path, token, host string, want int) {
		t.Helper()
		req, e := http.NewRequest(method, url+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if host != "" {
			req.Host = host
		}
		req.Header.Set("X-Conflux-Principal", "admin")
 req.Header.Set("X-Conflux-Request-ID","spoofed-token")
		req.Header.Set("X-Forwarded-For", "127.0.0.1")
		resp, e := cl.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		if e != nil {
			t.Fatal(e)
		}
		if preview && (resp.ProtoMajor != 3 || resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h3" || resp.Header.Get("Alt-Svc") != "") { t.Fatalf("unexpected HTTP/3 transport: %s", resp.Proto) }
		if resp.StatusCode != want {
			t.Fatalf("%s %s: %d want %d: %s", method, path, resp.StatusCode, want, body)
		}
		id:=resp.Header.Get("X-Conflux-Request-ID")
 if len(id)!=32{t.Fatalf("missing server trace ID %q",id)}
 if want==200&&path=="/maps"{
  deadline:=time.Now().Add(time.Second)
  for {
   trace:=orch.Events.FilterTraces(diagnostics.Filter{Limit:10,RequestID:id})
   found:=false
   for _,v:=range trace.Entries{if v.Stage=="listener"&&v.Outcome=="dispatched"&&v.FluxID=="maps"&&v.Revision>0{found=true}}
   if found{break};if time.Now().After(deadline){t.Fatal("missing correlated trace",trace)};time.Sleep(time.Millisecond)
  }
 }
 if want == 200 && string(body) != "watch" {
			t.Fatalf("wrong handler identity %q", body)
		}
	}
	check(client, "GET", "/maps", "", "", 401)
	check(client, "GET", "/management/v1/system", "", "", 404)
	check(client, "GET", "/maps%2fhidden", "", "", 400)
	check(client, "GET", "/maps", "", "evil.internal", 421)
	identity, e := s.CreateClient(ctx, a, "watch", "Watch", "", now)
	if e != nil {
		t.Fatal(e)
	}
	on := true
	if _, e = s.UpdateClient(ctx, a, identity.ID, store.ClientUpdate{Enabled: &on}, now); e != nil {
		t.Fatal(e)
	}
	scope := security.Scope{Resource: "flux:maps", Action: "read"}
	issued, e := s.IssueClientCredential(ctx, a, identity.ID, "watch", []security.Scope{scope}, time.Hour, now)
	if e != nil {
		t.Fatal(e)
	}
	check(client, "GET", "/maps", issued.Token, "", 403)
	policy := store.PolicyChange{ClientID: identity.ID, Enabled: true, PolicyDefinition: security.PolicyDefinition{Name: "Allow maps", Rules: []security.Rule{{Effect: "allow", Scope: scope}}}}
	if _, e = s.PutPolicy(ctx, a, "allow", policy, now); e != nil {
		t.Fatal(e)
	}
	check(client, "GET", "/maps", issued.Token, "", 200)
	if preview {
		// Exercise the actual registered Vault/egress snapshot and the
		// native guarded listener, not a separate unscoped HTTP/3 client.
		probe := connectivity.Definition{ID:"quic-origin",Name:"QUIC origin",Kind:connectivity.UpstreamKind,Configuration:connectivity.Configuration{Upstream:&connectivity.Upstream{Origin:url,TrustProfileID:"trust",AllowedCIDRs:[]string{"127.0.0.1/32"},AllowLoopback:true}}}
		put(probe,0)
		out,err:=New(v,orch,orch.Events,protected)
		if err!=nil{t.Fatal(err)}
		defer out.Close(ctx)
		if err=out.EnableHTTP3UpstreamPreview("quic-origin=require-h3");err!=nil{t.Fatal(err)}
		req,_:=http.NewRequest("GET",url+"/maps",nil)
		req.Header.Set("Authorization","Bearer "+issued.Token)
		call,stop:=context.WithTimeout(ctx,8*time.Second)
		resp,err:=out.DoUpstream(call,probe.ID,req)
		if err!=nil{stop();t.Fatal(err)}
		body,readErr:=io.ReadAll(resp.Body);resp.Body.Close();stop()
		if readErr!=nil||resp.ProtoMajor!=3||resp.StatusCode!=200||string(body)!="watch"{t.Fatalf("scoped outbound: %s %d %q %v",resp.Proto,resp.StatusCode,body,readErr)}
		req,_=http.NewRequest("GET",url+"/maps",nil)
		req.Header.Set("Authorization","Bearer "+issued.Token)
		call,stop=context.WithTimeout(ctx,8*time.Second)
		resp,err=out.DoUpstream(call,probe.ID,req)
		if err!=nil{stop();t.Fatal(err)}
		body,readErr=io.ReadAll(resp.Body);resp.Body.Close();stop()
		if readErr!=nil||resp.ProtoMajor!=3||resp.StatusCode!=200||string(body)!="watch"{t.Fatal("reused outbound failed",readErr)}
		d:=out.Diagnostics().Upstream
		if d.HTTP3Attempts!=2||d.HTTP3Responses!=2||d.HTTP3Connections!=1||d.HTTP3Reused!=1||d.HTTP3Fallbacks!=0||d.HTTP3Failed!=0 {t.Fatal(d)}
		closeCall,closeStop:=context.WithTimeout(ctx,3*time.Second)
		if err=out.Close(closeCall);err!=nil{closeStop();t.Fatal(err)}
		closeStop()
		if n:=out.Diagnostics().NetworkResources.ActiveSessions;n!=0{t.Fatal("outbound session leaked",n)}
        drained:=out.Diagnostics().Upstream
        if drained.HTTP3StreamsStarted!=2||drained.HTTP3ActiveStreams!=0||drained.HTTP3ActiveConnections!=0||drained.HTTP3PeakConnections!=1||drained.HTTP3PeakStreams==0||drained.HTTP3HandshakeFailed!=0{t.Fatalf("HTTP/3 drain accounting: %+v",drained)}
	}
	if preview {
		tcp := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}, Timeout: 4*time.Second}
		defer tcp.CloseIdleConnections()
		req, _ := http.NewRequest("GET", url+"/maps", nil)
		req.Header.Set("Authorization","Bearer "+issued.Token)
		resp, err := tcp.Do(req)
		if err != nil { t.Fatal(err) }
		body, err := io.ReadAll(resp.Body); resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || resp.ProtoMajor != 1 || string(body) != "watch" || resp.Header.Get("Alt-Svc") != "" { t.Fatalf("TCP parity: %s %d %q %v",resp.Proto,resp.StatusCode,body,err) }
	}
	// Persist a dependency-free worker revision and admit a separate token.
	// Revocation during dispatch must be observed by the live callback.
	s.EnableWorkerExecution()
	probe := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "worker-probe", Name: "Worker probe", Type: flux.DirectHandlerType, Runtime: flux.DedicatedWorker, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET"],"static_format":"text","static_body":"watch"}`)}
	if _, e = s.SaveFlux(ctx, probe, 0); e != nil {
		t.Fatal(e)
	}
	put(connectivity.Definition{ID: "worker-probe-route", Name: "Worker probe", Kind: connectivity.RouteKind, Configuration: connectivity.Configuration{Route: &connectivity.Route{ListenerID: "edge", Host: "127.0.0.1", PathPrefix: "/worker-probe", FluxID: probe.ID, Action: "read"}}}, 0)
	probeScope := security.Scope{Resource: "flux:" + probe.ID, Action: "read"}
	probeToken, e := s.IssueClientCredential(ctx, a, identity.ID, "probe", []security.Scope{probeScope}, time.Hour, now)
	if e != nil {
		t.Fatal(e)
	}
	probePolicy := store.PolicyChange{ClientID: identity.ID, Enabled: true, PolicyDefinition: security.PolicyDefinition{Name: "Worker probe", Rules: []security.Rule{{Effect: "allow", Scope: probeScope}}}}
	if _, e = s.PutPolicy(ctx, a, "allow-probe", probePolicy, now); e != nil {
		t.Fatal(e)
	}
	probeCredential <- [2]string{identity.ID, probeToken.Credential.ID}
	check(client, "GET", "/worker-probe", probeToken.Token, "", 200)
	check(client, "GET", "/worker-probe", probeToken.Token, "", 401)
	if independent {
		st, _ := m.Status("edge")
		if st.Ownership != "independent" || st.OwnerPID <= 0 || st.OwnerPID == os.Getpid() {
			t.Fatal(st)
		}
		proc, e := os.FindProcess(st.OwnerPID)
		if e != nil {
			t.Fatal(e)
		}
		if e = proc.Kill(); e != nil {
			t.Fatal(e)
		}
		_ = proc.Release()
		deadline := time.Now().Add(12 * time.Second)
		failed := false
		for time.Now().Before(deadline) {
			reconcile()
			next, _ := m.Status("edge")
			if next.State == "failed" {
				failed = true
			}
			if failed && next.State == "running" && next.OwnerPID != st.OwnerPID {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		next, _ := m.Status("edge")
		if !failed || next.State != "running" || next.OwnerPID == st.OwnerPID {
			t.Fatal("owner recovery", next)
		}
		check(client, "GET", "/maps", issued.Token, "", 200)
	}
	check(client, "POST", "/maps", issued.Token, "", 405)
	check(client, "GET", "/maps2", issued.Token, "", 403) // wildcard, not prefix lookalike.
	r.Route.FluxID = "missing"
	put(r, 1)
	check(client, "GET", "/maps", issued.Token, "", 403) // live route update without reconcile.
	r.Route.FluxID = "maps"
	put(r, 2)
	check(client, "GET", "/maps", issued.Token, "", 200)
	d.Enabled = false
	if _, e = orch.Apply(ctx, d, 1); e != nil {
		t.Fatal(e)
	}
	check(client, "GET", "/maps", issued.Token, "", 503)
	d.Enabled = true
	if _, e = orch.Apply(ctx, d, 2); e != nil {
		t.Fatal(e)
	}
	check(client, "GET", "/maps", issued.Token, "", 200)

	// Stage 5D-F: exercise real listener -> admission -> leased proxy ->
	// registered local upstream, alongside the existing generic handler.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Conflux-Principal") != "" {
			w.WriteHeader(500)
			return
		}
		if r.Method == "POST" {
			n, e := io.Copy(io.Discard, r.Body)
			if e != nil {
				w.WriteHeader(400)
				return
			}
			fmt.Fprint(w, n)
			return
		}
		w.Header().Add("Set-Cookie", "upstream=secret")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, r.URL.RequestURI())
	}))
	defer upstream.Close()
	proxyUp := connectivity.Definition{ID: "proxy-origin", Name: "Proxy origin", Kind: connectivity.UpstreamKind, Configuration: connectivity.Configuration{Upstream: &connectivity.Upstream{Origin: upstream.URL, AllowPlainHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowLoopback: true}}}
	put(proxyUp, 0)
	if e = lib.RegisterHTTPPreparation(func(ctx context.Context, d flux.Definition) (int64, error) {
		return v.PrepareHTTPDependencies(ctx, d, protected, time.Now())
	}); e != nil {
		t.Fatal(e)
	}
	if e = lib.RegisterHTTPProxy(func(d flux.Definition, p runtime.PreparedHTTP) (runtime.Instance, error) {
		return httpflux.NewProxy(d.ID, p.Settings, m.DoFluxUpstream)
	}); e != nil {
		t.Fatal(e)
	}
	proxyDef := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "proxy", Name: "Proxy", Type: flux.HTTPProxyType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"proxy-origin"}, Settings: json.RawMessage(`{"upstream_id":"proxy-origin","path_mode":"strip-prefix","query_mode":"allowlist","query_allowlist":["q"],"methods":["GET","POST"],"streaming":true,"max_request_bytes":2097152}`)}
	if _, e = orch.Apply(ctx, proxyDef, 0); e != nil {
		t.Fatal(e)
	}
	proxyRoute := connectivity.Definition{ID: "proxy-route", Name: "Proxy route", Kind: connectivity.RouteKind, Configuration: connectivity.Configuration{Route: &connectivity.Route{ListenerID: "edge", Host: "127.0.0.1", PathPrefix: "/proxy", FluxID: "proxy", Action: "read"}}}
	put(proxyRoute, 0)
	uploadRoute := connectivity.Definition{ID: "upload-route", Name: "Upload route", Kind: connectivity.RouteKind, Configuration: connectivity.Configuration{Route: &connectivity.Route{ListenerID: "edge", Host: "127.0.0.1", PathPrefix: "/upload", FluxID: "proxy", Action: "invoke"}}}
	put(uploadRoute, 0)
	uploadScope := security.Scope{Resource: "flux:proxy", Action: "invoke"}
	proxyScope := security.Scope{Resource: "flux:proxy", Action: "read"}
	proxyToken, e := s.IssueClientCredential(ctx, a, identity.ID, "proxy", []security.Scope{proxyScope, uploadScope}, time.Hour, now)
	if e != nil {
		t.Fatal(e)
	}
	proxyPolicy := store.PolicyChange{ClientID: identity.ID, Enabled: true, PolicyDefinition: security.PolicyDefinition{Name: "Proxy", Rules: []security.Rule{{Effect: "allow", Scope: proxyScope}, {Effect: "allow", Scope: uploadScope}}}}
	if _, e = s.PutPolicy(ctx, a, "allow-proxy", proxyPolicy, now); e != nil {
		t.Fatal(e)
	}
	proxyCheck := func(want int, wantBody string) {
		t.Helper()
		req, e := http.NewRequest("GET", url+"/proxy/tile/?q=a%20b&discard=yes", nil)
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "Bearer "+proxyToken.Token)
		req.Header.Set("Cookie", "other=secret")
		req.Header.Set("X-Forwarded-For", "spoof")
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		body, e := io.ReadAll(resp.Body)
		if e != nil || resp.StatusCode != want || resp.Header.Get("Set-Cookie") != "" || wantBody != "" && string(body) != wantBody {
			t.Fatalf("proxy: %d %q %v", resp.StatusCode, body, e)
		}
	}
	proxyCheck(200, "/tile/?q=a%20b")
	// Exercise the configured upload limit through the actual native listener,
	// not only a direct HTTP adapter test. Both known and chunked bodies
	// exceed the historical 1 MiB blanket cap.
	payload := strings.Repeat("x", 2<<20)
	for _, body := range []io.Reader{strings.NewReader(payload), io.NopCloser(strings.NewReader(payload))} {
		req, e := http.NewRequest("POST", url+"/upload/echo", body)
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "Bearer "+proxyToken.Token)
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		if e != nil || resp.StatusCode != 200 || string(b) != "2097152" {
			t.Fatalf("stream upload: %d %q %v", resp.StatusCode, b, e)
		}
	}
	proxyDef.Enabled = false
	if _, e = orch.Apply(ctx, proxyDef, 1); e != nil {
		t.Fatal(e)
	}
	proxyCheck(503, "")
	proxyDef.Enabled = true
	if _, e = orch.Apply(ctx, proxyDef, 2); e != nil {
		t.Fatal(e)
	}
	proxyCheck(200, "/tile/?q=a%20b")
	// Resource edits take effect on the next operation and cannot loop to
	// the local service listener, even if its address was explicitly allowed.
	proxyUp.Upstream.Origin = "https://" + l.Listener.Address
	proxyUp.Upstream.AllowPlainHTTP = false
	proxyUp.Upstream.TrustProfileID = "trust"
	put(proxyUp, 1)
	proxyCheck(502, "")
	if e = s.RevokeClientCredential(ctx, a, identity.ID, issued.Credential.ID, now); e != nil {
		t.Fatal(e)
	}
	check(client, "GET", "/maps", issued.Token, "", 401)
	// Mutate the listener to mTLS; the old generation must reject even a
	// reused keepalive connection before reconciliation runs.
	l.Listener.ClientTrustProfileID = "trust"
	put(l, 2)
	check(client, "GET", "/maps", issued.Token, "", 503)
	reconcile()
	status("edge", "running", "ready")
	pair, e := tls.X509KeyPair([]byte(cc), []byte(ck))
	if e != nil {
		t.Fatal(e)
	}
	if preview {
		noCert := newClient(nil)
		if resp, err := noCert.Get(url+"/maps"); err == nil {resp.Body.Close(); t.Fatal("HTTP/3 mTLS accepted without certificate")}
	}
	mtls := newClient(&pair)
	check(mtls, "GET", "/maps", "", "", 401)
	cert, e := v.EnrollClientCertificate(ctx, a, identity.ID, store.ClientCertificateEnrollment{Label: "watch", TrustProfileID: "trust", CertificatePEM: cc, Scopes: []security.Scope{scope}}, time.Hour, now)
	if e != nil {
		t.Fatal(e)
	}
	check(mtls, "GET", "/maps", "", "", 200)
	check(mtls, "GET", "/maps", issued.Token, "", 401)
	if e = s.RevokeClientCertificate(ctx, a, identity.ID, cert.Fingerprint, now); e != nil {
		t.Fatal(e)
	}
	check(mtls, "GET", "/maps", "", "", 401)
	no := false
	keypair, e = v.Update(ctx, a, keypair.ID, store.VaultUpdate{Enabled: &no, ExpectedRevision: keypair.Revision}, now)
	if e != nil {
		t.Fatal(e)
	}
	check(mtls, "GET", "/maps", "", "", 503)
	reconcile()
	status("edge", "failed", "tls_material_invalid")
	checkClosed(t, l.Listener.Address)
	if preview { checkUDPClosed(t,l.Listener.Address) }
	keypair, e = v.Update(ctx, a, keypair.ID, store.VaultUpdate{Enabled: &on, ExpectedRevision: keypair.Revision}, now)
	if e != nil {
		t.Fatal(e)
	}
	reconcile()
	status("edge", "running", "ready")
	// Counters persist across listener generations and distinguish admission outcomes.
	diag := m.Diagnostics()
	var counters ListenerCounters
	for _, row := range diag.Listeners {
		if row.ID == "edge" {
			counters = row.Counters
		}
	}
	if counters.Requests < 18 || counters.Admitted < 4 || counters.Dispatched != counters.Admitted || counters.AuthenticationDenied < 4 || counters.PolicyDenied < 2 || counters.NoRoute < 1 || counters.InvalidRequests < 3 || counters.Unavailable < 2 || counters.Connections < 2 || counters.TLSGuardRejected < 1 || counters.ActiveRequests != 0 {
		t.Fatalf("unexpected listener counters: %+v", counters)
	}
	if preview {
        if counters.QUICConnections==0||counters.QUICHandshakeValidated==0||counters.QUICRequests==0||counters.QUICPeakStreams==0||counters.QUICPacketsRead==0||counters.QUICPacketsWritten==0||counters.QUICBytesRead==0||counters.QUICBytesWritten==0 {
            t.Fatalf("missing HTTP/3 protocol metrics: %+v",counters)
        }
        if counters.QUICPeakConnections>http3PreviewConnections {
            t.Fatalf("invalid HTTP/3 accounting: %+v",counters)
        }
    } else if counters.QUICConnections!=0||counters.QUICRequests!=0 {t.Fatal("TCP populated QUIC counters")}
    if diag.ReconcileAttempts < 5 || diag.ReconcileErrors != 0 || diag.LastReconcileSuccess == nil || len(diag.ProtectedAddresses) != 2 {
		t.Fatalf("unexpected reconcile diagnostics: %+v", diag)
	}
	// New manager reconstructs persisted enabled listeners after shutdown.
	for _, tr := range h3Clients { _ = tr.Close() }
	closeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if e = m.Close(closeCtx); e != nil {
		t.Fatal(e)
	}
	checkClosed(t, l.Listener.Address)
	if preview {
        checkUDPClosed(t,l.Listener.Address)
        for _,row:=range m.Diagnostics().Listeners{
            c:=row.Counters
            if c.QUICActiveConnections!=0||c.QUICActiveStreams!=0||c.QUICConnections!=c.QUICHandshakeValidated+c.QUICHandshakeIncomplete{t.Fatalf("QUIC drain accounting: %+v",c)}
        }
    }
    m2, e := New(v, orch, orch.Events, protected)
	if e != nil {
		t.Fatal(e)
	}
	defer m2.Close(ctx)
	if independent {
		if e = m2.EnableIndependentIngress(); e != nil {
			t.Fatal(e)
		}
	}
	if e = m2.Reconcile(ctx); e != nil {
		t.Fatal(e)
	}
	if st, _ := m2.Status("edge"); st.State != "running" || st.HTTPTransport != "" {
		t.Fatal(st)
	}
	if preview { checkUDPClosed(t,l.Listener.Address) }
	for _, row := range m2.Diagnostics().Listeners {
		if row.Counters.Requests != 0 || row.Counters.Connections != 0 {
			t.Fatal("process counters reused after restart")
		}
	}
	l.Listener.Enabled = false
	put(l, 3)
	if e = m2.Reconcile(ctx); e != nil {
		t.Fatal(e)
	}
	checkClosed(t, l.Listener.Address)
	// Even an explicitly allowlisted upstream cannot contact the actual
	// non-default management address protected by this manager.
	up := connectivity.Definition{ID: "upstream", Name: "Upstream", Kind: connectivity.UpstreamKind, Configuration: connectivity.Configuration{Upstream: &connectivity.Upstream{Origin: "http://" + p1.Addr().String(), AllowPlainHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowLoopback: true}}}
	put(up, 0)
	req, _ := http.NewRequest("GET", up.Upstream.Origin, strings.NewReader(""))
	dialCtx, dc := context.WithTimeout(ctx, time.Second)
	defer dc()
	if resp, e := m2.DoUpstream(dialCtx, up.ID, req); e == nil {
		resp.Body.Close()
		t.Fatal("protected management upstream connected")
	}
	if u := m2.Diagnostics().Upstream; u.Attempts != 1 || u.TransportFailed != 1 || u.ResponsesOpened != 0 {
		t.Fatalf("outbound counters: %+v", u)
	}
	statusCheck, e := m2.UpstreamStatus(ctx, up.ID, now)
	if e != nil || statusCheck.Valid || statusCheck.Code != "egress_denied" || statusCheck.NetworkTested {
		t.Fatalf("protected status: %+v %v", statusCheck, e)
	}
	if u := m2.Diagnostics().Upstream; u.Attempts != 1 {
		t.Fatal("configuration check initiated an outbound operation")
	}
}
