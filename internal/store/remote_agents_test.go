package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/remoteagent"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

func dropSchema25ForTest(t *testing.T, s *Store) {
	t.Helper()
	dropSchema26ForTest(t, s)
	if _, e := s.db.Exec("DROP TABLE remote_agent_credentials; DELETE FROM permissions WHERE permission='management.remote-agents.write'; DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version=25; PRAGMA user_version=24"); e != nil {
		t.Fatal(e)
	}
}

type agentTestCA struct {
	cert  *x509.Certificate
	key   ed25519.PrivateKey
	roots *x509.CertPool
}

func newAgentTestCA(t *testing.T, now time.Time) agentTestCA {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Agent test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return agentTestCA{cert, key, roots}
}
func (c agentTestCA) leaf(t *testing.T, serial int64, usage x509.ExtKeyUsage, now time.Time) (tls.Certificate, string) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Agent test leaf"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, e := x509.CreateCertificate(rand.Reader, template, c.cert, pub, c.key)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
func TestRemoteAgentMTLSLifecycle(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	s, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().Truncate(time.Second)
	if e = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("agent-session")}
	if _, e = s.CompleteLogin(ctx, admin, "agent-session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	node := topology.Node{ID: "remote-a", Kind: "remote", Name: "Remote A", Enabled: true}
	if _, e = s.PutTopologyNode(ctx, a, node, 0, now); e != nil {
		t.Fatal(e)
	}
	other := node
	other.ID = "remote-b"
	if _, e = s.PutTopologyNode(ctx, a, other, 0, now); e != nil {
		t.Fatal(e)
	}
	dropSchema25ForTest(t, s)
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	_, core, e := s.TopologyNodes(ctx)
	if e != nil {
		t.Fatal(e)
	}
	ca := newAgentTestCA(t, now)
	serverPair, serverPEM := ca.leaf(t, 2, x509.ExtKeyUsageServerAuth, now)
	pair, leafPEM := ca.leaf(t, 3, x509.ExtKeyUsageClientAuth, now)
	otherPair, otherPEM := ca.leaf(t, 4, x509.ExtKeyUsageClientAuth, now)
	untrustedCA := newAgentTestCA(t, now)
	untrusted, _ := untrustedCA.leaf(t, 5, x509.ExtKeyUsageClientAuth, now)
	server := httptest.NewUnstartedServer(remoteagent.Handler(ca.roots, func(ctx context.Context, state *tls.ConnectionState, h remoteagent.Heartbeat, when time.Time) (remoteagent.Ack, error) {
		return s.RecordAgentHeartbeat(ctx, state, h, ca.roots, when)
	}))
	server.TLS = remoteagent.ServerTLS(serverPair, ca.roots)
	server.StartTLS()
	defer server.Close()
	client := remoteagent.NewClient(pair, ca.roots)
	defer client.CloseIdleConnections()
	stranger := remoteagent.NewClient(otherPair, ca.roots)
	defer stranger.CloseIdleConnections()
	bad := remoteagent.NewClient(untrusted, ca.roots)
	defer bad.CloseIdleConnections()
	h := remoteagent.Heartbeat{Protocol: remoteagent.Protocol, NodeID: node.ID, CoreIdentity: core, Version: "test", OS: "linux", Arch: "amd64", Features: []string{"heartbeat-v1"}}
	if _, e = remoteagent.Send(ctx, client, server.URL, h); !errors.Is(e, remoteagent.ErrUnauthorized) {
		t.Fatal("unenrolled accepted", e)
	}
	if _, e = remoteagent.Send(ctx, bad, server.URL, h); e == nil {
		t.Fatal("untrusted TLS accepted")
	}
	enroll := AgentEnrollment{NodeRevision: 1, CertificatePEM: leafPEM, ExpiresInSeconds: 120}
	if _, e = s.EnrollRemoteAgent(ctx, SessionActor{}, node.ID, enroll, ca.roots, now); e == nil {
		t.Fatal("unauthorized enrollment")
	}
	wrong := enroll
	wrong.CertificatePEM = serverPEM
	if _, e = s.EnrollRemoteAgent(ctx, a, node.ID, wrong, ca.roots, now); !errors.Is(e, remoteagent.ErrInvalid) {
		t.Fatal("server cert enrolled", e)
	}
	cred, e := s.EnrollRemoteAgent(ctx, a, node.ID, enroll, ca.roots, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.EnrollRemoteAgent(ctx, a, other.ID, enroll, ca.roots, now); !errors.Is(e, ErrConflict) {
		t.Fatal("fingerprint reused", e)
	}
	if _, e = remoteagent.Send(ctx, stranger, server.URL, h); !errors.Is(e, remoteagent.ErrUnauthorized) {
		t.Fatal("trusted but unregistered accepted", e)
	}
	wrongH := h
	wrongH.NodeID = other.ID
	if _, e = remoteagent.Send(ctx, client, server.URL, wrongH); !errors.Is(e, remoteagent.ErrUnauthorized) {
		t.Fatal("wrong node accepted", e)
	}
	wrongH = h
	wrongH.CoreIdentity = "00000000000000000000000000000000"
	if _, e = remoteagent.Send(ctx, client, server.URL, wrongH); !errors.Is(e, remoteagent.ErrUnauthorized) {
		t.Fatal("wrong Core accepted", e)
	}
	ack, e := remoteagent.Send(ctx, client, server.URL, h)
	if e != nil || ack.NodeRevision != 1 {
		t.Fatal(ack, e)
	}
	if _, e = remoteagent.Send(ctx, client, server.URL, h); !errors.Is(e, remoteagent.ErrRate) {
		t.Fatal("rate limit", e)
	}
	status, e := s.RemoteAgentStatuses(ctx, now.Add(-time.Second), time.Now())
	if e != nil || len(status) != 2 || status[0].State != "online" || status[0].Credential.Report.Version != "test" {
		t.Fatal(status, e)
	}
	status, e = s.RemoteAgentStatuses(ctx, now.Add(-time.Second), now.Add(90*time.Second))
	if e != nil || status[0].State != "offline" {
		t.Fatal(status, e)
	}
	status, e = s.RemoteAgentStatuses(ctx, now.Add(-time.Second), now.Add(120*time.Second))
	if e != nil || status[0].State != "expired" {
		t.Fatal(status, e)
	}
	res, e := client.Get(server.URL + "/management/v1/system")
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatal("management route exposed", res.StatusCode)
	}
	if e = s.RevokeRemoteAgent(ctx, a, node.ID, cred.Fingerprint, now); e != nil {
		t.Fatal(e)
	}
	if _, e = remoteagent.Send(ctx, client, server.URL, h); !errors.Is(e, remoteagent.ErrUnauthorized) {
		t.Fatal("revoked cert accepted over keepalive", e)
	}
	enroll.CertificatePEM = otherPEM
	if _, e = s.EnrollRemoteAgent(ctx, a, node.ID, enroll, ca.roots, now); e != nil {
		t.Fatal(e)
	}
	if _, e = remoteagent.Send(ctx, stranger, server.URL, h); e != nil {
		t.Fatal(e)
	}
	node.Name = "Updated"
	if _, e = s.PutTopologyNode(ctx, a, node, 1, now); e != nil {
		t.Fatal(e)
	}
	if _, e = remoteagent.Send(ctx, stranger, server.URL, h); !errors.Is(e, remoteagent.ErrUnauthorized) {
		t.Fatal("stale node revision accepted", e)
	}
	status, e = s.RemoteAgentStatuses(ctx, now.Add(-time.Second), time.Now())
	if e != nil || status[0].State != "stale_revision" {
		t.Fatal(status, e)
	}
}
func TestSchema25MigrationRollback(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	dropSchema25ForTest(t, s)
	if _, e = s.db.Exec("CREATE TABLE remote_agent_credentials(id TEXT)"); e != nil {
		t.Fatal(e)
	}
	if e = s.migrate(ctx); e == nil {
		t.Fatal("migration conflict accepted")
	}
	var n int
	if e = s.db.QueryRow("PRAGMA user_version").Scan(&n); e != nil || n != 24 {
		t.Fatal(n, e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM schema_migrations WHERE version=25").Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
}
