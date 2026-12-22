package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

func topologyFlux(ctx context.Context, tx *sql.Tx, id string) (FluxRecord, error) {
	var out FluxRecord
	var raw []byte
	e := tx.QueryRowContext(ctx, "SELECT revision,definition FROM fluxes WHERE id=?", id).Scan(&out.Revision, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrNotFound
	}
	if e != nil {
		return out, e
	}
	if json.Unmarshal(raw, &out.Definition) != nil || out.Definition.ID != id || out.Definition.Validate() != nil || out.Revision == 0 {
		return FluxRecord{}, topology.ErrInvalid
	}
	return out, nil
}

// Edges describe desired configuration, never observed connections. Settings,
// Vault references, credential material and endpoint addresses are not copied.
func graphFlux(g *topology.GraphBuilder, rec FluxRecord, core string) string {
	d := rec.Definition
	v := g.Vertex("flux", d.ID, rec.Revision)
	if d.Runtime == flux.Embedded || flux.IsWorkerRuntime(d.Runtime) {
		g.Link(v, core, "desired-placement")
	}
	for _, id := range d.ResourceRefs {
		g.Link(v, g.Vertex("resource", id, 0), "references")
	}
	if d.PolicyRef != "" {
		g.Link(v, g.Vertex("resource", d.PolicyRef, 0), "uses-policy")
	}
	if d.RequestPipeline != "" {
		g.Link(v, g.Vertex("pipeline", d.RequestPipeline, d.RequestPipelineRevision), "request-pipeline")
	}
	if d.ResponsePipeline != "" {
		g.Link(v, g.Vertex("pipeline", d.ResponsePipeline, d.ResponsePipelineRevision), "response-pipeline")
	}
	if d.WorkerGroup != "" {
		g.Link(v, g.Vertex("worker-group", d.WorkerGroup, d.WorkerGroupRevision), "worker-group")
	}
	return v
}
func (s *Store) FluxTopology(ctx context.Context, id string) (topology.Graph, error) {
	if !topology.ValidID(id) {
		return topology.Graph{}, topology.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return topology.Graph{}, e
	}
	defer tx.Rollback()
	rec, e := topologyFlux(ctx, tx, id)
	if e != nil {
		return topology.Graph{}, e
	}
	g := topology.NewGraph()
	core := g.Vertex("node", topology.LocalID, 0)
	v := graphFlux(g, rec, core)
	var owner string
	e = tx.QueryRowContext(ctx, "SELECT deployment_id FROM blueprint_flux_owners WHERE flux_id=?", id).Scan(&owner)
	if e == nil {
		g.Link(g.Vertex("deployment", owner, 0), v, "owns")
	} else if !errors.Is(e, sql.ErrNoRows) {
		return topology.Graph{}, e
	}
	return g.Build()
}
func (s *Store) DeploymentTopology(ctx context.Context, id string) (topology.Graph, error) {
	if !topology.ValidID(id) {
		return topology.Graph{}, topology.ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return topology.Graph{}, e
	}
	defer tx.Rollback()
	d, e := deploymentHead(ctx, tx, id)
	if e != nil {
		return topology.Graph{}, e
	}
	rows, e := ownedFluxes(ctx, tx, id)
	if e != nil {
		return topology.Graph{}, e
	}
	owned := map[string]ownedFlux{}
	for _, v := range rows {
		owned[v.Key] = v
	}
	if e = checkOwnedBaseline(d, owned); e != nil {
		return topology.Graph{}, e
	}
	g := topology.NewGraph()
	core := g.Vertex("node", topology.LocalID, 0)
	dep := g.Vertex("deployment", id, d.Revision)
	g.Link(dep, g.Vertex("blueprint", d.Plan.Request.BlueprintID, d.Plan.Request.BlueprintRevision), "instantiates")
	active := serviceMap(d.Plan)
	vertices := map[string]string{}
	for _, v := range rows {
		fv := graphFlux(g, v.Record, core)
		vertices[v.Key] = fv
		relation := "owns-retired"
		if _, ok := active[v.Key]; ok {
			relation = "owns"
		}
		g.Link(dep, fv, relation)
	}
	for _, v := range d.Plan.Services {
		for _, key := range v.DependsOn {
			g.Link(vertices[v.Key], vertices[key], "depends-on")
		}
	}
	for _, b := range d.Plan.Resources {
		if b.Kind != "secret-ref" {
			g.Link(dep, g.Vertex("resource", b.ID, 0), "requires-resource")
		}
	}
	for _, pin := range d.Plan.Pins {
		// These are approved dependency pins, not verified current availability.
		switch pin.Kind {
		case "resource", "pipeline", "pipeline-head", "worker-group":
			g.Link(dep, g.Vertex(pin.Kind, pin.ID, pin.Revision), "approved-pin")
		}
	}
	return g.Build()
}
