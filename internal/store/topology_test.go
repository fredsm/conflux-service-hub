package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

func dropSchema24ForTest(t *testing.T, s *Store) {
	t.Helper()
	dropSchema25ForTest(t, s)
	if _, e := s.db.Exec("DROP TABLE topology_node_revisions; DROP TABLE topology_nodes; DROP TABLE topology_core_identity; DELETE FROM permissions WHERE permission IN ('management.topology.read','management.topology.write'); DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version=24; PRAGMA user_version=23"); e != nil {
		t.Fatal(e)
	}
}
func TestTopologyRegistryGraphAndPlacement(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	s, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1700000000, 0)
	if e = s.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	admin, e := s.CredentialByName(ctx, "admin")
	if e != nil {
		t.Fatal(e)
	}
	a := SessionActor{UserID: admin.UserID, TokenHash: []byte("topology-session")}
	if _, e = s.CompleteLogin(ctx, admin, "topology-session", a.TokenHash, now); e != nil {
		t.Fatal(e)
	}
	dropSchema24ForTest(t, s)
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	nodes, identity, e := s.TopologyNodes(ctx)
	if e != nil || len(nodes) != 1 || len(identity) != 32 || nodes[0].Definition.ID != topology.LocalID {
		t.Fatal(nodes, e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	_, again, e := s.TopologyNodes(ctx)
	if e != nil || again != identity {
		t.Fatal("identity changed", e)
	}
	c := topology.Capability{Type: flux.DirectHandlerType, Runtime: flux.Embedded}
	remote := topology.Node{ID: "remote-a", Kind: "remote", Name: "Remote A", Enabled: true, Labels: map[string]string{"zone": "west"}, ExpectedCapabilities: []topology.Capability{c}}
	if _, e = s.PutTopologyNode(ctx, SessionActor{}, remote, 0, now); e == nil {
		t.Fatal("unauthorized node write")
	}
	if _, e = s.PutTopologyNode(ctx, a, remote, 0, now); e != nil {
		t.Fatal(e)
	}
	remote.Name = "Remote Updated"
	if _, e = s.PutTopologyNode(ctx, a, remote, 0, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale node write", e)
	}
	if _, e = s.PutTopologyNode(ctx, a, remote, 1, now); e != nil {
		t.Fatal(e)
	}
	historic, e := s.TopologyNodeRevision(ctx, remote.ID, 1)
	if e != nil || historic.Definition.Name != "Remote A" {
		t.Fatal(historic, e)
	}
	local := nodes[0].Definition
	local.Labels = map[string]string{"zone": "east"}
	if _, e = s.PutTopologyNode(ctx, a, local, 1, now); e != nil {
		t.Fatal(e)
	}
	local.Enabled = false
	if _, e = s.PutTopologyNode(ctx, a, local, 2, now); e == nil {
		t.Fatal("local disabled")
	}
	local.Enabled = true
	local.ExpectedCapabilities = []topology.Capability{c}
	if _, e = s.PutTopologyNode(ctx, a, local, 2, now); e == nil {
		t.Fatal("local forged capabilities")
	}
	service := func(id string) blueprint.Service {
		return blueprint.Service{Definition: flux.Definition{APIVersion: "conflux/v1alpha1", ID: id, Name: id, Type: flux.DirectHandlerType, Runtime: flux.Embedded, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET"],"static_format":"text","static_body":"hello"}`)}}
	}
	doc := blueprint.Definition{APIVersion: blueprint.APIVersion, ID: "demo", Name: "Demo", Services: []blueprint.Service{service("one"), service("two")}}
	doc.Services[1].DependsOn = []string{"one"}
	if _, e = s.PutBlueprint(ctx, a, doc, 0, now); e != nil {
		t.Fatal(e)
	}
	req := blueprint.ResolveRequest{ID: "site", BlueprintID: "demo", BlueprintRevision: 1}
	pr := PlacementRequest{Blueprint: &req}
	p, e := s.PreviewPlacement(ctx, pr, []topology.Capability{c}, true, now)
	if e != nil || len(p.Services) != 2 || p.Services[0].SelectedNode != topology.LocalID || !p.Advisory || p.Token == "" {
		t.Fatal(p, e)
	}
	repeat, e := s.PreviewPlacement(ctx, pr, []topology.Capability{c}, true, now)
	if e != nil || repeat.Token != p.Token {
		t.Fatal("unstable plan", e)
	}
	pr.Constraints.RequiredLabels = map[string]string{"zone": "west"}
	p, e = s.PreviewPlacement(ctx, pr, []topology.Capability{c}, true, now)
	if e != nil || p.Services[0].SelectedNode != "" {
		t.Fatal("remote selected", p, e)
	}
	if _, e = s.Flux(ctx, "site-one"); !errors.Is(e, ErrNotFound) {
		t.Fatal("preview mutated Flux", e)
	}
	bp, e := s.PreviewBlueprintDeployment(ctx, a, req, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CommitBlueprintDeployment(ctx, a, req, bp.Token, now); e != nil {
		t.Fatal(e)
	}
	g, e := s.DeploymentTopology(ctx, "site")
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, edge := range g.Edges {
		if edge.Relation == "depends-on" && edge.From == "flux:site-two@1" && edge.To == "flux:site-one@1" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing dependency", g)
	}
	pr = PlacementRequest{DeploymentID: "site", ExpectedRevision: 1}
	p, e = s.PreviewPlacement(ctx, pr, []topology.Capability{c}, true, now)
	if e != nil || len(p.Services) != 2 || p.Services[0].SelectedNode != topology.LocalID {
		t.Fatal(p, e)
	}
	pr.ExpectedRevision = 2
	if _, e = s.PreviewPlacement(ctx, pr, []topology.Capability{c}, true, now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale source", e)
	}
	pr = PlacementRequest{FluxID: "site-one", ExpectedRevision: 1}
	p, e = s.PreviewPlacement(ctx, pr, nil, false, now)
	if e != nil || p.Services[0].SelectedNode != "" {
		t.Fatal("offline Core selected", p, e)
	}
	if _, e = s.FluxTopology(ctx, "site-one"); e != nil {
		t.Fatal(e)
	}
}
func TestSchema24MigrationRollback(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	dropSchema24ForTest(t, s)
	if _, e = s.db.Exec("CREATE TABLE topology_nodes(id TEXT)"); e != nil {
		t.Fatal(e)
	}
	if e = s.migrate(ctx); e == nil {
		t.Fatal("migration conflict accepted")
	}
	var n int
	if e = s.db.QueryRow("PRAGMA user_version").Scan(&n); e != nil || n != 23 {
		t.Fatal(n, e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='topology_core_identity'").Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
}
