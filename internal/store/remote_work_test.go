package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/remoteagent"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

func dropSchema26ForTest(t *testing.T, s *Store) {
	t.Helper()
	if _, e := s.db.Exec("DROP TABLE remote_operations; DROP TABLE remote_assignment_revisions; DROP TABLE remote_assignments; DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version=26; PRAGMA user_version=25"); e != nil {
		t.Fatal(e)
	}
}
func TestRemoteWorkMigrationRollback(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	dropSchema26ForTest(t, s)
	if _, e = s.db.Exec("CREATE TABLE remote_operations(id TEXT)"); e != nil {
		t.Fatal(e)
	}
	if e = s.migrate(ctx); e == nil {
		t.Fatal("migration conflict accepted")
	}
	var n int
	if e = s.db.QueryRow("PRAGMA user_version").Scan(&n); e != nil || n != 25 {
		t.Fatal(n, e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='remote_assignments'").Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
}
func TestRemoteWorkLifecycle(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	now := time.Now().Truncate(time.Second)
	if e = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("work-session")}
	if _, e = s.CompleteLogin(ctx, admin, "work-session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	node := topology.Node{ID: "remote-a", Kind: "remote", Name: "Remote A", Enabled: true, ExpectedCapabilities: []topology.Capability{remoteagent.StaticCapability()}}
	if _, e = s.PutTopologyNode(ctx, a, node, 0, now); e != nil {
		t.Fatal(e)
	}
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "static-demo", Name: "Static demo", Type: flux.DirectHandlerType, Runtime: flux.Embedded, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET","HEAD"],"static_format":"text","static_body":"hello"}`)}
	// Resolve and instantiate a real Blueprint as the remote assignment source.
	doc := blueprint.Definition{APIVersion: blueprint.APIVersion, ID: "remote-template", Name: "Remote template", Services: []blueprint.Service{{Definition: d}}}
	if _, e = s.PutBlueprint(ctx, a, doc, 0, now); e != nil {
		t.Fatal(e)
	}
	req := blueprint.ResolveRequest{ID: "site", BlueprintID: doc.ID, BlueprintRevision: 1}
	plan, e := s.PreviewBlueprintDeployment(ctx, a, req, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CommitBlueprintDeployment(ctx, a, req, plan.Token, now); e != nil {
		t.Fatal(e)
	}
	d = plan.Services[0].Definition
	_, core, e := s.TopologyNodes(ctx)
	if e != nil {
		t.Fatal(e)
	}
	ca := newAgentTestCA(t, now)
	serverPair, _ := ca.leaf(t, 2, x509.ExtKeyUsageServerAuth, now)
	pair, pem := ca.leaf(t, 3, x509.ExtKeyUsageClientAuth, now)
	cred, e := s.EnrollRemoteAgent(ctx, a, node.ID, AgentEnrollment{NodeRevision: 1, CertificatePEM: pem, ExpiresInSeconds: 1800}, ca.roots, now)
	if e != nil {
		t.Fatal(e)
	}
	var clock atomic.Int64
	clock.Store(now.Unix())
	server := httptest.NewUnstartedServer(remoteagent.Handler(ca.roots, func(ctx context.Context, state *tls.ConnectionState, h remoteagent.Heartbeat, _ time.Time) (remoteagent.Ack, error) {
		return s.RecordAgentHeartbeat(ctx, state, h, ca.roots, time.Unix(clock.Load(), 0))
	}))
	server.TLS = remoteagent.ServerTLS(serverPair, ca.roots)
	server.StartTLS()
	defer server.Close()
	client := remoteagent.NewClient(pair, ca.roots)
	defer client.CloseIdleConnections()
	h := remoteagent.Heartbeat{Protocol: remoteagent.Protocol, NodeID: node.ID, CoreIdentity: core, Version: "test", OS: "linux", Arch: "amd64", Features: []string{"heartbeat-v1", remoteagent.StaticFeature}, Capabilities: []topology.Capability{remoteagent.StaticCapability()}}
	definition := RemoteAssignment{ID: "assignment-a", NodeID: node.ID, NodeRevision: 1, Fingerprint: cred.Fingerprint, FluxID: d.ID, FluxRevision: 1, Enabled: true}
	if _, e = s.PutRemoteAssignment(ctx, a, definition, 0, now); !errors.Is(e, ErrConflict) {
		t.Fatal("assignment without capability report", e)
	}
	ack, e := remoteagent.Send(ctx, client, server.URL, h)
	if e != nil || len(ack.Assignments) != 0 || ack.LeaseSeconds != remoteagent.LeaseSeconds {
		t.Fatal(ack, e)
	}
	if _, e = s.PutRemoteAssignment(ctx, SessionActor{}, definition, 0, now); e == nil {
		t.Fatal("unauthorized assignment")
	}
	if _, e = s.PutRemoteAssignment(ctx, a, definition, 0, now); e != nil {
		t.Fatal(e)
	}
	task := remoteagent.Task{ID: "operation-a", AssignmentID: definition.ID, AssignmentRevision: 1, Method: "GET"}
	if o, e := s.QueueRemoteOperation(ctx, a, task, now); e != nil || o.State != "queued" {
		t.Fatal(o, e)
	}
	now = now.Add(remoteagent.Interval)
	clock.Store(now.Unix())
	ack, e = remoteagent.Send(ctx, client, server.URL, h)
	if e != nil || len(ack.Assignments) != 1 || ack.Task == nil || *ack.Task != task {
		t.Fatal(ack, e)
	}
	var supervisor remoteagent.Supervisor
	result, e := supervisor.Apply(h, ack, now, now)
	if e != nil || result == nil || result.Body != "hello" {
		t.Fatal(result, e)
	}
	h.Observed = supervisor.Observe(now)
	h.Result = result
	now = now.Add(remoteagent.Interval)
	clock.Store(now.Unix())
	ack, e = remoteagent.Send(ctx, client, server.URL, h)
	if e != nil || ack.Task != nil {
		t.Fatal(ack, e)
	}
	o, e := s.RemoteOperation(ctx, task.ID, now)
	if e != nil || o.State != "succeeded" || o.Result == nil || o.Result.Body != "hello" {
		t.Fatal(o, e)
	}
	o, e = s.QueueRemoteOperation(ctx, a, task, now)
	if e != nil || o.State != "succeeded" {
		t.Fatal(o, e)
	}
	rows, e := s.RemoteAssignments(ctx, now)
	if e != nil || len(rows) != 1 || rows[0].State != "observed_ready" {
		t.Fatal(rows, e)
	}
	// An acknowledgement lost after dispatch is not retried.
	task.ID = "operation-b"
	task.Method = "HEAD"
	if _, e = s.QueueRemoteOperation(ctx, a, task, now); e != nil {
		t.Fatal(e)
	}
	h.Result = nil
	now = now.Add(remoteagent.Interval)
	clock.Store(now.Unix())
	ack, e = remoteagent.Send(ctx, client, server.URL, h)
	if e != nil || ack.Task == nil || *ack.Task != task {
		t.Fatal(ack, e)
	}
	now = now.Add(remoteagent.Interval)
	clock.Store(now.Unix())
	ack, e = remoteagent.Send(ctx, client, server.URL, h)
	if e != nil || ack.Task != nil {
		t.Fatal("redispatched", ack, e)
	}
	now = now.Add(time.Minute)
	clock.Store(now.Unix())
	o, e = s.RemoteOperation(ctx, task.ID, now)
	if e != nil || o.State != "expired" {
		t.Fatal(o, e)
	}
	// Emergency stop of a managed Flux fences the same grant even while its
	// certificate remains valid. No remote operation can resume it.
	d.Enabled = false
	if _, e = s.StopFluxAuthorized(ctx, a, d, 1, now); e != nil {
		t.Fatal(e)
	}
	ack, e = remoteagent.Send(ctx, client, server.URL, h)
	if e != nil || len(ack.Assignments) != 0 || ack.Task != nil {
		t.Fatal("source stop did not fence", ack, e)
	}
	if _, e = supervisor.Apply(h, ack, now, now); e != nil {
		t.Fatal(e)
	}
	if _, e = supervisor.Execute(task, now); e == nil {
		t.Fatal("stopped source still executable")
	}
	if e = s.RevokeRemoteAgent(ctx, a, node.ID, cred.Fingerprint, now); e != nil {
		t.Fatal(e)
	}
	if _, e = remoteagent.Send(ctx, client, server.URL, h); !errors.Is(e, remoteagent.ErrUnauthorized) {
		t.Fatal("revoked accepted", e)
	}
	o, e = s.RemoteOperation(ctx, "operation-a", now)
	if e != nil || o.State != "cancelled" || o.Result != nil {
		t.Fatal(o, e)
	}
	definition.Enabled = false
	if _, e = s.PutRemoteAssignment(ctx, a, definition, 1, now); e != nil {
		t.Fatal(e)
	}
	historic, e := s.RemoteAssignmentRevision(ctx, definition.ID, 1)
	if e != nil || !historic.Definition.Enabled {
		t.Fatal(historic, e)
	}
}
