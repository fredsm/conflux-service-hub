package core

import (
	"context"
	"encoding/json"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/vault"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestEmbeddedUDPRelay(t *testing.T) { testUDPRelay(t, false) }
func testUDPRelay(t *testing.T, independent bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	listen := func() *net.UDPConn {
		c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	target := listen()
	defer target.Close()
	free := listen()
	bind := free.LocalAddr().(*net.UDPAddr).AddrPort()
	free.Close()
	dest := target.LocalAddr().(*net.UDPAddr).AddrPort()
	if bind.Port() == 8443 || bind.Port() == 8444 || dest.Port() == 8443 || dest.Port() == 8444 {
		t.Skip("reserved ephemeral port")
	}
	path := filepath.Join(t.TempDir(), "db")
	app, e := OpenWithNetwork(ctx, path, vault.DefaultKeyDir(path), nil, nil, nil, false, nil, nil, nil, []netip.AddrPort{bind})
	if e != nil {
		t.Fatal(e)
	}
	defer app.Close()
	if independent {
		if e = app.EnableIndependentIngress(); e != nil {
			t.Fatal(e)
		}
	}
	now := time.Now()
	if e = app.Store.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := app.Store.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	actor := store.SessionActor{UserID: admin.UserID, TokenHash: []byte("udp-session")}
	if _, e = app.Store.CompleteLogin(ctx, admin, "udp-session", actor.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	l := connectivity.Definition{ID: "edge", Name: "Edge", Kind: connectivity.ListenerKind, Configuration: connectivity.Configuration{Listener: &connectivity.Listener{Address: bind.String(), Protocol: "udp", Enabled: true, Network: &connectivity.NetworkListener{FluxID: "udp-example", SourceCIDRs: []string{"127.0.0.1/32"}}}}}
	ep := connectivity.Definition{ID: "target", Name: "Target", Kind: connectivity.NetworkEndpointKind, Configuration: connectivity.Configuration{NetworkEndpoint: &connectivity.NetworkEndpoint{Protocol: "udp", Host: "127.0.0.1", Port: dest.Port()}}}
	policy := connectivity.Definition{ID: "policy", Name: "Policy", Kind: connectivity.DestinationPolicyKind, Configuration: connectivity.Configuration{DestinationPolicy: &connectivity.DestinationPolicy{AllowedHosts: []string{"127.0.0.1"}, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowedPorts: []uint16{dest.Port()}, AllowLoopback: true}}}
	for _, r := range []connectivity.Definition{l, ep, policy} {
		if _, e = app.Vault.PutConnectivity(ctx, actor, r, 0, now); e != nil {
			t.Fatal(r.ID, e)
		}
	}
	if e = app.Plane.Reconcile(ctx); e != nil {
		t.Fatal(e)
	}
	if st, _ := app.Plane.Status("edge"); st.State == "running" {
		t.Fatal("listener running without Flux")
	}
	cfg := flux.NetworkSettings{ListenerID: "edge", EndpointID: "target", DestinationPolicyID: "policy", IdleSeconds: 5, MaxDurationSeconds: 15, MaxSessions: 2, MaxBytesPerSession: 2048, MaxDatagramBytes: 32, MaxPacketsPerSecond: 20}
	raw, _ := json.Marshal(cfg)
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "udp-example", Name: "UDP example", Type: flux.UDPProxyType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"edge", "target", "policy"}, Settings: raw}
	if _, e = app.Orchestrator.Apply(ctx, d, 0); e != nil {
		t.Fatal(e)
	}
	if e = app.Plane.Reconcile(ctx); e != nil {
		t.Fatal(e)
	}
	if st, _ := app.Plane.Status("edge"); st.State != "running" || (independent && st.Ownership != "embedded") {
		t.Fatal(st)
	}
	target.SetDeadline(time.Now().Add(5 * time.Second))
	peers := make(chan netip.AddrPort, 2)
	result := make(chan error, 1)
	go func() {
		buf := make([]byte, 128)
		for i := 0; i < 2; i++ {
			n, a, e := target.ReadFromUDPAddrPort(buf)
			if e != nil {
				result <- e
				return
			}
			peers <- a
			if _, e = target.WriteToUDPAddrPort(buf[:n], a); e != nil {
				result <- e
				return
			}
		}
		result <- nil
	}()
	for _, msg := range []string{"first", "other-client"} {
		client := listen()
		defer client.Close()
		client.SetDeadline(time.Now().Add(5 * time.Second))
		if _, e = client.WriteToUDPAddrPort([]byte(msg), bind); e != nil {
			t.Fatal(e)
		}
		b := make([]byte, 128)
		n, peer, e := client.ReadFromUDPAddrPort(b)
		if e != nil || string(b[:n]) != msg || peer != bind {
			t.Fatal(n, peer, e)
		}
	}
	if e = <-result; e != nil {
		t.Fatal(e)
	}
	if a, b := <-peers, <-peers; a == b {
		t.Fatal("clients shared an upstream socket")
	}
	client := listen()
	defer client.Close()
	if _, e = client.WriteToUDPAddrPort(make([]byte, 33), bind); e != nil {
		t.Fatal(e)
	}
	target.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	if _, _, e = target.ReadFromUDPAddrPort(make([]byte, 64)); e == nil {
		t.Fatal("oversized datagram forwarded")
	}
	d.Enabled = false
	if _, e = app.Orchestrator.Apply(ctx, d, 1); e != nil {
		t.Fatal(e)
	}
	if e = app.Plane.Reconcile(ctx); e != nil {
		t.Fatal(e)
	}
	if st, _ := app.Plane.Status("edge"); st.State == "running" {
		t.Fatal("disabled listener still running")
	}
	if s := app.Plane.Diagnostics().NetworkResources; s.ActiveDatagrams != 0 || s.ReservedBufferBytes != 0 || s.PeakSessions < 1 {
		t.Fatal(s)
	}
	for _, l := range app.Plane.Diagnostics().Listeners {
		if l.ID == "edge" && (l.Counters.UDPActiveSessions != 0 || l.Counters.UDPPacketsToClient != 2 || l.Counters.UDPDropped == 0) {
			t.Fatal(l.Counters)
		}
	}
}
