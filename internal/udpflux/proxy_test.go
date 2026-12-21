package udpflux

import (
	"context"
	"encoding/json"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestSessionExpiryAndAmplification(t *testing.T) {
	target, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer target.Close()
	cfg := flux.NetworkSettings{ListenerID: "edge", EndpointID: "target", DestinationPolicyID: "policy", IdleSeconds: 1, MaxDurationSeconds: 5, MaxSessions: 1, MaxBytesPerSession: 1024, MaxDatagramBytes: 64, MaxPacketsPerSecond: 10}
	raw, _ := json.Marshal(cfg)
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "relay", Name: "Relay", Type: flux.UDPProxyType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"edge", "target", "policy"}, Settings: raw}
	p, e := New(d)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if e = p.Start(ctx); e != nil {
		t.Fatal(e)
	}
	defer p.Stop(ctx)
	lease := runtime.NetworkLease{FluxID: "relay", Revision: 1, ListenerID: "edge", ListenerGeneration: "generation"}
	source := netip.MustParseAddrPort("127.0.0.1:20000")
	released := make(chan struct{}, 1)
	replies := make(chan string, 4)
	drops := make(chan struct{}, 4)
	a := runtime.DatagramAdmission{Lease: lease, Source: source,
		Dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp4", target.LocalAddr().String())
		},
		Check:   func(context.Context) error { return nil },
		Reserve: func() (func(), bool) { return func() { released <- struct{}{} }, true },
		Reply:   func(b []byte) error { replies <- string(b); return nil },
		Report: func(code string, n uint64) {
			if code == "amplification" {
				drops <- struct{}{}
			}
		},
	}
	if e = p.DispatchDatagram(runtime.WithDatagramAdmission(ctx, a), lease, source, []byte("a")); e != nil {
		t.Fatal(e)
	}
	target.SetDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 64)
	n, peer, e := target.ReadFromUDP(b)
	if e != nil || string(b[:n]) != "a" {
		t.Fatal(n, e)
	}
	if _, e = target.WriteToUDP([]byte("too-long"), peer); e != nil {
		t.Fatal(e)
	}
	select {
	case <-drops:
	case <-ctx.Done():
		t.Fatal("amplification not rejected")
	}
	if _, e = target.WriteToUDP([]byte("ok"), peer); e != nil {
		t.Fatal(e)
	}
	select {
	case got := <-replies:
		if got != "ok" {
			t.Fatal(got)
		}
	case <-ctx.Done():
		t.Fatal("reply missing")
	}
	if _, e = target.WriteToUDP([]byte("x"), peer); e != nil {
		t.Fatal(e)
	}
	select {
	case <-drops:
	case <-ctx.Done():
		t.Fatal("unsolicited packet accepted")
	}
	select {
	case <-released:
	case <-ctx.Done():
		t.Fatal("idle session not reclaimed")
	}
	if e = p.Stop(ctx); e != nil {
		t.Fatal(e)
	}
}
