package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/quic-go/quic-go/http3"
)

// Fixture-only loss injection. Deliberately hide raw socket optimizations
// so every outgoing datagram passes this one-shot loss gate.
type http3LossPacket struct {
 net.PacketConn
 armed atomic.Bool
 dropped atomic.Int64
}
func(p *http3LossPacket)WriteTo(b []byte,a net.Addr)(int,error){
 if len(b)>=100&&b[0]&0x80==0&&p.armed.CompareAndSwap(true,false){
  p.dropped.Add(1)
  return len(b),nil
 }
 return p.PacketConn.WriteTo(b,a)
}
func TestHTTP3OutboundPoolMultiplexAndRetire(t *testing.T) {
	tcp := httptest.NewTLSServer(http.NotFoundHandler())
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", strings.TrimPrefix(tcp.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	loss:=&http3LossPacket{PacketConn:udp}
 gate := make(chan struct{})
	var gateOnce sync.Once
	defer gateOnce.Do(func() { close(gate) })
	h3 := &http3.Server{TLSConfig: &tls.Config{Certificates: tcp.TLS.Certificates}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test-Peer", r.RemoteAddr)
		if r.URL.Path == "/hold" {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			select {
			case <-gate:
			case <-r.Context().Done():
				return
			}
		}
		if r.URL.Path=="/loss"{_,_=io.WriteString(w,strings.Repeat("loss-recovery",8192));return}
        _, _ = io.WriteString(w, "ok")
	})}
	defer h3.Close()
	go func() { _ = h3.Serve(loss) }()
	roots := x509.NewCertPool()
	roots.AddCert(tcp.Certificate())
	pool := NewHTTP3Pool()
	life, stop := context.WithCancel(context.Background())
	defer stop()
	defer pool.Drain()
	var active, streams, connected, reused atomic.Int64
	makeClient := func(generation, scope string) *http.Client {
		t.Helper()
		u := connectivity.Upstream{Origin: tcp.URL, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowLoopback: true}
		cfg, err := OutboundTLS("127.0.0.1", roots, nil)
		if err != nil {
			t.Fatal(err)
		}
		cl, err := UpstreamClient(u, cfg, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx := WithHTTP3Upstream(context.Background(), HTTP3UpstreamSelection{ID: "origin", Scope: scope, Pool: pool, Lifetime: life, Mode: connectivity.HTTPUpstreamRequireH3,
			Admit: func() (func(), func(), bool) {
				active.Add(1)
				var once sync.Once
				return func() { once.Do(func() { active.Add(-1) }) }, func() {}, true
			},
			ReserveStream: func() (func(), bool) {
				streams.Add(1)
				var once sync.Once
				return func() { once.Do(func() { streams.Add(-1) }) }, true
			},
			Observe: func(event string) {
				if event == "connected" {
					connected.Add(1)
				}
				if event == "reused" {
					reused.Add(1)
				}
			},
		})
		if err = ApplyHTTP3UpstreamVersion(ctx, "origin", u, cl, generation); err != nil {
			t.Fatal(err)
		}
		return cl
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	call := func(generation, scope, path string) *http.Response {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, "GET", tcp.URL+path, nil)
		resp, err := makeClient(generation, scope).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.ProtoMajor != 3 {
			resp.Body.Close()
			t.Fatal("not HTTP/3")
		}
		return resp
	}
	read := func(r *http.Response) {
		t.Helper()
		b, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(b) != "ok" {
			t.Fatalf("bad body %q %v", b, err)
		}
	}
	held := call("1", "flux-a", "/hold")
	defer held.Body.Close()
	second := call("1", "flux-a", "/other")
	if held.Header.Get("X-Test-Peer") != second.Header.Get("X-Test-Peer") {
		t.Fatal("not multiplexed")
	}
	read(second)
	if active.Load() != 1 || streams.Load() != 1 || connected.Load() != 1 || reused.Load() != 1 {
		t.Fatal("socket/stream accounting mismatch")
	}
	// Drop one real short-header datagram while another stream is held.
 // The same native QUIC connection must recover without TCP fallback or
 // replaying the HTTP operation. No fragile absolute latency threshold.
 loss.armed.Store(true)
 started:=time.Now()
 recovering:=call("1","flux-a","/loss")
 data,e:=io.ReadAll(recovering.Body);recovering.Body.Close()
 if e!=nil||string(data)!=strings.Repeat("loss-recovery",8192)||loss.dropped.Load()!=1||recovering.Header.Get("X-Test-Peer")!=held.Header.Get("X-Test-Peer")||connected.Load()!=1||streams.Load()!=1{
  t.Fatalf("packet loss recovery failed bytes=%d dropped=%d err=%v",len(data),loss.dropped.Load(),e)
 }
 t.Logf("native HTTP/3 one-datagram recovery: %s, %d response bytes",time.Since(started),len(data))
 // A fresh registry revision must not reuse the old TLS connection.
	fresh := call("2", "flux-a", "/other")
	if fresh.Header.Get("X-Test-Peer") == held.Header.Get("X-Test-Peer") {
		t.Fatal("stale revision reused")
	}
	read(fresh)
	if active.Load() != 2 {
		t.Fatal("active old connection retired prematurely")
	}
	// Same origin but a different Flux context must not share identity.
	other := call("2", "flux-b", "/other")
	if other.Header.Get("X-Test-Peer") == fresh.Header.Get("X-Test-Peer") {
		t.Fatal("cross-scope reuse")
	}
	read(other)
	gateOnce.Do(func() { close(gate) })
	read(held)
	pool.Drain()
	if err = pool.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	if active.Load() != 0 || streams.Load() != 0 {
		t.Fatalf("leaked %d connections %d streams", active.Load(), streams.Load())
	}
}

func TestHTTP3OutboundStreamWatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newHTTP3StreamWatch(50*time.Millisecond, cancel)
	defer w.stop()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("idle stream not canceled")
	}
}
