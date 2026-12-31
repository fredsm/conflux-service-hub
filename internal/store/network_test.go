package store

import (
	"context"
	"encoding/json"
	"errors"
 "net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

func TestSchema18MigrationAndNetworkDraftFence(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	now := time.Unix(1700000000, 0)
	if err = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	admin, err := s.CredentialByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	actor := SessionActor{UserID: admin.UserID, TokenHash: []byte("network-session")}
	if _, err = s.CompleteLogin(ctx, admin, "network-session", actor.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	existing := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "existing", Name: "Existing", Type: "test", Runtime: flux.Embedded}
	if _, err = s.SaveFlux(ctx, existing, 0); err != nil {
		t.Fatal(err)
	}
	// 18 and 19 only change schema markers. Removing them reconstructs the actual
	// pre-18 format before any new network configuration has been written.
	dropSchema20ForTest(t,s)
	if _, err = s.db.Exec("DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=18; PRAGMA user_version=17"); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Health(ctx); err != nil {
		t.Fatal(err)
	}
	if r, e := s.Flux(ctx, existing.ID); e != nil || r.Revision != 1 {
		t.Fatal(r, e)
	}
	if _, e := s.AuthenticateSession(ctx, actor.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	listeners := connectivity.Definition{ID: "edge", Name: "Edge", Kind: connectivity.ListenerKind, Configuration: connectivity.Configuration{Listener: &connectivity.Listener{Address: "127.0.0.1:19999", Protocol: "tcp", Network: &connectivity.NetworkListener{FluxID: "tcp-flux", SourceCIDRs: []string{"127.0.0.1/32"}}}}}
	dest := connectivity.Definition{ID: "target", Name: "Target", Kind: connectivity.NetworkEndpointKind, Configuration: connectivity.Configuration{NetworkEndpoint: &connectivity.NetworkEndpoint{Protocol: "tcp", Host: "192.0.2.1", Port: 9000}}}
	policy := connectivity.Definition{ID: "policy", Name: "Policy", Kind: connectivity.DestinationPolicyKind, Configuration: connectivity.Configuration{DestinationPolicy: &connectivity.DestinationPolicy{AllowedHosts: []string{"192.0.2.1"}, AllowedCIDRs: []string{"192.0.2.1/32"}, AllowedPorts: []uint16{9000}}}}
	for _, d := range []connectivity.Definition{listeners, dest, policy} {
		if _, err = s.PutConnectivity(ctx, actor, d, 0, now); err != nil {
			t.Fatal(d.ID, err)
		}
	}
	// Reconstruct an actual schema-18 store containing network metadata. 19
    // is marker-only, so nothing other than the marker is removed.
 dropSchema20ForTest(t,s)
 if _,err=s.db.Exec("DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version=19; PRAGMA user_version=18");err!=nil{t.Fatal(err)}
 if err=s.Close();err!=nil{t.Fatal(err)}
 s,err=Open(ctx,path);if err!=nil{t.Fatal(err)}
 if err=s.Health(ctx);err!=nil{t.Fatal(err)}
 if r,e:=s.Connectivity(ctx,"policy");e!=nil||r.Revision!=1||!r.Definition.DestinationPolicy.AllowsEndpoint(*dest.NetworkEndpoint){t.Fatal(r,e)}
	listeners.Listener.Enabled = true
	if _, err = s.PutConnectivity(ctx, actor, listeners, 1, now); !errors.Is(err, connectivity.ErrInvalid) {
		t.Fatal("enabled listener", err)
	}
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "tcp-flux", Name: "TCP", Type: flux.TCPProxyType, Runtime: flux.Embedded, Enabled: true, ResourceRefs: []string{"edge", "target", "policy"}, Settings: json.RawMessage(`{"listener_id":"edge","endpoint_id":"target","destination_policy_id":"policy","tls_mode":"plain","connect_timeout_seconds":5,"idle_seconds":30,"max_duration_seconds":300,"max_sessions":4,"max_bytes_per_session":1048576}`)}
	draft, err := s.SaveManagedDraft(ctx, actor, d, 0, "", now)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := s.ValidateNetworkConfiguration(ctx, d)
	if err != nil || pins.EndpointRevision != 1 || pins.ListenerRevision != 1 || pins.DestinationPolicyRevision != 1 {
		t.Fatal(pins, err)
	}
	if _, err = s.SaveFlux(ctx, d, 0); !errors.Is(err, flux.ErrNetworkUnavailable) {
		t.Fatal("network desired state enabled", err)
	}
	d.Enabled = false
	if _, err = s.SaveFlux(ctx, d, 0);err!=nil{t.Fatal("disable must be possible without deployment opt-in",err)}
	if err = s.DeleteConnectivity(ctx, actor, dest.ID, 1, now); !errors.Is(err, connectivity.ErrConflict) {
		t.Fatal("referenced endpoint deleted", err)
	}
	policy.DestinationPolicy.AllowedPorts = []uint16{9001}
	if _, err = s.PutConnectivity(ctx, actor, policy, 1, now); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ValidateNetworkConfiguration(ctx, d); !errors.Is(err, connectivity.ErrReference) {
		t.Fatal("stale policy admitted", err)
	}
	if read, e := s.ManagedDraft(ctx, d.ID); e != nil || read.Token != draft.Token {
		t.Fatal(read, e)
	}
}

func TestUDPDeploymentGate(t *testing.T){
 ctx:=context.Background()
 s,e:=Open(ctx,filepath.Join(t.TempDir(),"db"));if e!=nil{t.Fatal(e)};defer s.Close()
 now:=time.Now()
 if e=s.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
 admin,e:=s.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
 a:=SessionActor{UserID:admin.UserID,TokenHash:[]byte("udp-deployment")}
 if _,e=s.CompleteLogin(ctx,admin,"udp-deployment",a.TokenHash,now);e!=nil{t.Fatal(e)}
 l:=connectivity.Definition{ID:"udp-edge",Name:"UDP Edge",Kind:connectivity.ListenerKind,Configuration:connectivity.Configuration{Listener:&connectivity.Listener{Address:"127.0.0.1:19999",Protocol:"udp",Enabled:true,Network:&connectivity.NetworkListener{FluxID:"udp",SourceCIDRs:[]string{"127.0.0.1/32"}}}}}
 if _,e=s.PutConnectivity(ctx,a,l,0,now);!errors.Is(e,connectivity.ErrInvalid){t.Fatal("unapproved enabled listener",e)}
 protected:=[]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:8443"),netip.MustParseAddrPort("127.0.0.1:8444")}
 if e=s.EnableUDPProxy(ctx,[]netip.AddrPort{protected[0]},protected);!errors.Is(e,connectivity.ErrInvalid){t.Fatal("approved management bind",e)}
 if e=s.EnableUDPProxy(ctx,[]netip.AddrPort{netip.MustParseAddrPort(l.Listener.Address)},protected);e!=nil{t.Fatal(e)}
 if !s.UDPListenerApproved(*l.Listener)||s.TCPListenerApproved(*l.Listener){t.Fatal("protocol gates not independent")}
 if _,e=s.PutConnectivity(ctx,a,l,0,now);e!=nil{t.Fatal(e)}
}
