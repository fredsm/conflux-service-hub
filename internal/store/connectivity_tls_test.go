package store

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/testutil"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestTLSProfileValidatedRotation(t *testing.T){
	ctx:=context.Background()
	path:=filepath.Join(t.TempDir(),"db")
	now:=time.Unix(1800000000,0)
	s,e:=Open(ctx,path);if e!=nil{t.Fatal(e)}
	defer func(){s.Close()}()
	v,e:=OpenVault(ctx,s,vault.NewKeyring(vault.DefaultKeyDir(path)),now);if e!=nil{t.Fatal(e)}
	if e=s.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	cred,e:=s.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
	a:=SessionActor{UserID:cred.UserID,TokenHash:[]byte("admin-session")}
	if _,e=s.CompleteLogin(ctx,cred,"session",a.TokenHash,now);e!=nil{t.Fatal(e)}
	root1:=testutil.NewCA(t,now,"Root 1")
	root2:=testutil.NewCA(t,now,"Root 2")
	cert1,key1:=root1.Issue(t,now,x509.ExtKeyUsageServerAuth,"edge.internal",now.Add(48*time.Hour))
	cert2,key2:=root1.Issue(t,now,x509.ExtKeyUsageServerAuth,"edge.internal",now.Add(72*time.Hour))
	cert3,key3:=root2.Issue(t,now,x509.ExtKeyUsageServerAuth,"edge.internal",now.Add(96*time.Hour))
	create:=func(id,kind string,raw []byte)VaultRecord{
		t.Helper();defer clear(raw)
		r,e:=v.Create(ctx,a,VaultCreate{ID:id,Type:kind,Name:id,Value:raw},now);if e!=nil{t.Fatal(e)};return r
	}
	ca:=create("authorities","certificate",testutil.StringJSON(t,root1.PEM))
	keypair:=create("edge-material","tls-keypair",testutil.PairJSON(t,cert1,key1))
	var cipher []byte
	if e=s.db.QueryRowContext(ctx,"SELECT ciphertext FROM vault_records WHERE id=? AND version=1",keypair.ID).Scan(&cipher);e!=nil||bytes.Contains(cipher,[]byte("PRIVATE KEY")){t.Fatal("key not encrypted")}
	if e=v.SetGrant(ctx,a,keypair.ID,"arbitrary-flux",true,now);!errors.Is(e,ErrVaultInvalid){t.Fatalf("TLS keypair grant: %v",e)}
	bad:=testutil.PairJSON(t,cert1,key2)
	if _,e=v.Rotate(ctx,a,keypair.ID,keypair.Revision,bad,now);!errors.Is(e,ErrVaultInvalid){t.Fatalf("accepted key mismatch: %v",e)}
	clear(bad)
	trust:=connectivity.Definition{ID:"private-trust",Name:"Private trust",Kind:connectivity.TrustKind,Configuration:connectivity.Configuration{Trust:&connectivity.TrustProfile{Mode:"custom",Authorities:[]connectivity.VaultVersionRef{{Ref:"vault://authorities",Version:1}}}}}
	profile:=connectivity.Definition{ID:"edge-cert",Name:"Edge cert",Kind:connectivity.CertificateKind,Configuration:connectivity.Configuration{Certificate:&connectivity.CertificateProfile{Material:connectivity.VaultVersionRef{Ref:"vault://edge-material",Version:1},TrustProfileID:trust.ID,Usage:"server",Names:[]string{"edge.internal"}}}}
	if _,e=s.PutConnectivity(ctx,a,trust,0,now);!errors.Is(e,connectivity.ErrTLSMaterial){t.Fatalf("store bypassed Vault: %v",e)}
	put:=func(d connectivity.Definition,expected int64)ConnectivityRecord{
		t.Helper();r,e:=v.PutConnectivity(ctx,a,d,expected,now);if e!=nil||r.Revision!=expected+1{t.Fatalf("put %s: %+v %v",d.ID,r,e)};return r
	}
	put(trust,0)
	put(profile,0)
	edge:=connectivity.Definition{ID:"edge",Name:"Edge",Kind:connectivity.ListenerKind,Configuration:connectivity.Configuration{Listener:&connectivity.Listener{Address:"127.0.0.1:9443",Protocol:"https",CertificateProfileID:profile.ID,ClientTrustProfileID:trust.ID}}}
	put(edge,0)
	if e=s.DeleteConnectivity(ctx,a,profile.ID,1,now);!errors.Is(e,connectivity.ErrConflict){t.Fatalf("deleted referenced profile: %v",e)}
	status:=func(at time.Time,valid bool)TLSProfileStatus{
		t.Helper();st,e:=v.ConnectivityTLSStatus(ctx,profile.ID,at);if e!=nil||st.Valid!=valid{t.Fatalf("status %+v %v",st,e)};return st
	}
	original:=status(now,true).Certificate.SHA256
	status(now.Add(49*time.Hour),false)
	rotate:=func(r VaultRecord,raw []byte)VaultRecord{
		t.Helper();defer clear(raw)
		next,e:=v.Rotate(ctx,a,r.ID,r.Revision,raw,now);if e!=nil{t.Fatal(e)};return next
	}
	keypair=rotate(keypair,testutil.PairJSON(t,cert2,key2))
	if got:=status(now,true).Certificate.SHA256;got!=original{t.Fatal("new Vault version silently changed profile")}
	profile.Certificate.Material.Version=2
	put(profile,1)
	second:=status(now,true).Certificate.SHA256
	if second==original{t.Fatal("validated rotation did not change certificate")}
	if _,e=v.PutConnectivity(ctx,a,profile,1,now);!errors.Is(e,connectivity.ErrConflict){t.Fatalf("stale profile update: %v",e)}
	// Staging a new trust issuer cannot invalidate the existing certificate.
	ca=rotate(ca,testutil.StringJSON(t,root2.PEM))
	trust.Trust.Authorities[0].Version=ca.Version
	if _,e=v.PutConnectivity(ctx,a,trust,1,now);!errors.Is(e,connectivity.ErrTLSMaterial){t.Fatalf("accepted incompatible root rotation: %v",e)}
	keypair=rotate(keypair,testutil.PairJSON(t,cert3,key3))
	profile.Certificate.Material.Version=keypair.Version
	if _,e=v.PutConnectivity(ctx,a,profile,2,now);!errors.Is(e,connectivity.ErrTLSMaterial){t.Fatalf("accepted unknown issuer: %v",e)}
	if status(now,true).Certificate.SHA256!=second{t.Fatal("failed change did not preserve old cert")}
	// Overlap roots, repin certificate, then remove the old root.
	ca=rotate(ca,testutil.StringJSON(t,root1.PEM+root2.PEM))
	trust.Trust.Authorities[0].Version=ca.Version
	put(trust,1)
	put(profile,2)
	third:=status(now,true).Certificate.SHA256
	if third==second{t.Fatal("CA rotation did not introduce a new leaf")}
	ca=rotate(ca,testutil.StringJSON(t,root2.PEM))
	trust.Trust.Authorities[0].Version=ca.Version
	put(trust,2)
	if status(now,true).Certificate.SHA256!=third{t.Fatal("removing old CA broke new cert")}
	// Reopen the database and Vault with existing keys and pin.
	if e=s.Close();e!=nil{t.Fatal(e)}
	s,e=Open(ctx,path);if e!=nil{t.Fatal(e)}
	v,e=OpenVault(ctx,s,vault.NewKeyring(vault.DefaultKeyDir(path)),now);if e!=nil{t.Fatal(e)}
	if status(now,true).Certificate.SHA256!=third{t.Fatal("rotation lost on restart")}
	// Revocation remains live even for pinned historical values.
	no:=false;keypair,e=v.Update(ctx,a,keypair.ID,VaultUpdate{Enabled:&no,ExpectedRevision:keypair.Revision},now);if e!=nil{t.Fatal(e)}
	status(now,false)
	if e=v.Delete(ctx,a,keypair.ID,keypair.Revision,now);!errors.Is(e,ErrVaultConflict){t.Fatalf("deleted pinned material: %v",e)}
	yes:=true;keypair,e=v.Update(ctx,a,keypair.ID,VaultUpdate{Enabled:&yes,ExpectedRevision:keypair.Revision},now);if e!=nil{t.Fatal(e)}
	status(now,true)
	ca,e=v.Update(ctx,a,ca.ID,VaultUpdate{Enabled:&no,ExpectedRevision:ca.Revision},now);if e!=nil{t.Fatal(e)}
	status(now,false)
	if e=v.Delete(ctx,a,ca.ID,ca.Revision,now);!errors.Is(e,ErrVaultConflict){t.Fatalf("deleted pinned CA: %v",e)}
}

func TestConnectivitySchema8MigrationPreservesDefinitionsAndVault(t *testing.T){
	ctx:=context.Background()
	path:=filepath.Join(t.TempDir(),"db")
	now:=time.Unix(1800000000,0)
	s,e:=Open(ctx,path);if e!=nil{t.Fatal(e)}
	if e=s.BootstrapAdmin(ctx,"admin-id","admin","hash");e!=nil{t.Fatal(e)}
	c,e:=s.CredentialByName(ctx,"admin");if e!=nil{t.Fatal(e)}
	a:=SessionActor{UserID:c.UserID,TokenHash:[]byte("test-hash")}
	if _,e=s.CompleteLogin(ctx,c,"session",a.TokenHash,now);e!=nil{t.Fatal(e)}
	v,e:=OpenVault(ctx,s,vault.NewKeyring(vault.DefaultKeyDir(path)),now);if e!=nil{t.Fatal(e)}
	if _,e=v.Create(ctx,a,VaultCreate{ID:"legacy-secret",Type:"api-token",Name:"Legacy",Value:[]byte(`"legacy-token"`)},now);e!=nil{t.Fatal(e)}
	d:=connectivity.Definition{ID:"legacy-edge",Name:"Legacy edge",Kind:connectivity.ListenerKind,Configuration:connectivity.Configuration{Listener:&connectivity.Listener{Protocol:"https",Address:"127.0.0.1:9443"}}}
	if _,e=s.PutConnectivity(ctx,a,d,0,now);e!=nil{t.Fatal(e)}
	dropSchema17ForTest(t,s)
	if _,e=s.db.Exec("DROP TABLE worker_group_revisions; DROP TABLE worker_groups; DROP TABLE webdav_locks; DROP TABLE webdav_properties; DROP TABLE client_ssh_keys; DROP TABLE file_mutation_journal; DROP TABLE file_transfer_reservations; DROP TABLE file_client_quota_usage; DROP TABLE file_quota_usage; DROP TABLE file_upload_sessions; DROP TABLE payload_crypto_grants; DROP TABLE payload_crypto_usage; DROP TABLE pipeline_drafts; DROP TABLE pipeline_revisions; DROP TABLE pipeline_heads; DROP TABLE client_certificates; DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=9; PRAGMA user_version=8");e!=nil{t.Fatal(e)}
	if e=s.Close();e!=nil{t.Fatal(e)}
	s,e=Open(ctx,path);if e!=nil{t.Fatal(e)};defer s.Close()
	if e=s.Health(ctx);e!=nil{t.Fatal(e)}
	if _,e=s.AuthenticateSession(ctx,a.TokenHash,now);e!=nil{t.Fatal(e)}
	v,e=OpenVault(ctx,s,vault.NewKeyring(vault.DefaultKeyDir(path)),now);if e!=nil{t.Fatal(e)}
	if r,e:=v.Get(ctx,"legacy-secret");e!=nil||r.Version!=1{t.Fatalf("legacy Vault record lost: %+v %v",r,e)}
	if r,e:=s.Connectivity(ctx,d.ID);e!=nil||r.Revision!=1||r.Definition.Listener.Address!=d.Listener.Address{t.Fatalf("legacy listener lost: %+v %v",r,e)}
}
