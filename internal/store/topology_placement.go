package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

type PlacementRequest struct {
	FluxID           string                    `json:"flux_id,omitempty"`
	DeploymentID     string                    `json:"deployment_id,omitempty"`
	Blueprint        *blueprint.ResolveRequest `json:"blueprint,omitempty"`
	ExpectedRevision uint64                    `json:"expected_revision,omitempty"`
	Constraints      topology.Constraints      `json:"constraints"`
}

func (r PlacementRequest) validate() error {
	n := 0
	for _, id := range []string{r.FluxID, r.DeploymentID} {
		if id != "" {
			n++
			if !topology.ValidID(id) {
				return topology.ErrInvalid
			}
		}
	}
	if r.Blueprint != nil {
		n++
		if r.Blueprint.Validate() != nil || r.ExpectedRevision != 0 {
			return topology.ErrInvalid
		}
	} else if r.ExpectedRevision == 0 || r.ExpectedRevision >= 1<<63 {
		return topology.ErrInvalid
	}
	if n != 1 || r.Constraints.Validate() != nil {
		return topology.ErrInvalid
	}
	return nil
}

type PlacementPlan struct {
	SourceKind     string                      `json:"source_kind"`
	SourceID       string                      `json:"source_id"`
	SourceRevision uint64                      `json:"source_revision"`
	SourceDigest   string                      `json:"source_digest"`
	Constraints    topology.Constraints        `json:"constraints"`
	Services       []topology.ServicePlacement `json:"services"`
	Advisory       bool                        `json:"advisory"`
	Token          string                      `json:"token,omitempty"`
}

func (s *Store) localPlacementReasons(ctx context.Context, tx *sql.Tx, d flux.Definition, now time.Time) []string {
	reasons := []string{}
	// Test capability for enabled execution even for a disabled definition;
	// the result is advisory and cannot change its enablement.
	d.Enabled = true
	if flux.ValidateManagedSettings(d) != nil {
		return []string{"unsupported_configuration"}
	}
	if e := validateManagedDraftDependencies(ctx, tx, d, now); e != nil {
		reasons = append(reasons, "dependencies_or_configuration_unavailable")
	}
	if flux.IsWorkerRuntime(d.Runtime) {
		if !s.workerExecution.Load() {
			reasons = append(reasons, "worker_execution_disabled")
		} else if validateWorkerExecutionTx(ctx, tx, d, true) != nil {
			reasons = append(reasons, "worker_contract_or_capacity_unavailable")
		}
		return reasons
	}
	if d.Runtime != flux.Embedded {
		return append(reasons, "unsupported_runtime")
	}
	if flux.IsFileServiceType(d.Type) {
		if !(d.Type == flux.FileServiceType && s.httpsFiles.Load() || d.Type == flux.SFTPType && s.sftpFiles.Load() || d.Type == flux.WebDAVType && s.davFiles.Load()) {
			reasons = append(reasons, "native_file_service_disabled")
		}
	}
	if flux.IsNetworkType(d.Type) {
		cfg, e := flux.NetworkSettingsFor(d)
		if e != nil {
			return append(reasons, "network_configuration_unavailable")
		}
		listener, e := getConnectivity(ctx, tx, cfg.ListenerID)
		if e != nil || listener.Definition.Listener == nil {
			return append(reasons, "listener_unavailable")
		}
		l := *listener.Definition.Listener
		if !(d.Type == flux.TCPProxyType && s.tcpDeployment.Load() != nil && s.TCPListenerApproved(l) || d.Type == flux.UDPProxyType && s.udpDeployment.Load() != nil && s.UDPListenerApproved(l) || d.Type == flux.HTTPForwardProxyType && s.forwardDeployment.Load() != nil && s.ForwardListenerApproved(l)) {
			reasons = append(reasons, "native_listener_not_approved")
		}
	}
	return reasons
}

// PreviewPlacement is a consistent metadata read. It never reserves capacity,
// changes a Flux, resolves a secret value, contacts a node or starts runtime.
func (s *Store) PreviewPlacement(ctx context.Context, r PlacementRequest, local []topology.Capability, available bool, now time.Time) (PlacementPlan, error) {
	out := PlacementPlan{Constraints: r.Constraints, Advisory: true, Services: []topology.ServicePlacement{}}
	if e := r.validate(); e != nil {
		return out, e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	rows, identity, e := listTopologyNodes(ctx, tx)
	if e != nil {
		return out, e
	}
	nodes := topologyViews(rows, identity, local, available)
	records := []FluxRecord{}
	global := []string{}
	switch {
	case r.FluxID != "":
		rec, e := topologyFlux(ctx, tx, r.FluxID)
		if e != nil {
			return out, e
		}
		if rec.Revision != r.ExpectedRevision {
			return out, ErrConflict
		}
		records = append(records, rec)
		out.SourceKind = "flux"
		out.SourceID = r.FluxID
		out.SourceRevision = rec.Revision
		out.SourceDigest, e = pinDigest(rec)
		if e != nil {
			return out, e
		}
	case r.DeploymentID != "":
		dep, e := deploymentHead(ctx, tx, r.DeploymentID)
		if e != nil {
			return out, e
		}
		if dep.Revision != r.ExpectedRevision {
			return out, ErrConflict
		}
		owned, e := ownedFluxes(ctx, tx, dep.ID)
		if e != nil {
			return out, e
		}
		byKey := map[string]ownedFlux{}
		for _, v := range owned {
			byKey[v.Key] = v
		}
		if e = checkOwnedBaseline(dep, byKey); e != nil {
			return out, e
		}
		for _, v := range dep.Plan.Services {
			actual := byKey[v.Key].Record
			// Use current durable state, including a manual safety stop.
			records = append(records, actual)
		}
		out.SourceKind = "deployment"
		out.SourceID = dep.ID
		out.SourceRevision = dep.Revision
		out.SourceDigest, e = pinDigest(records)
		if e != nil {
			return out, e
		}
		check := dep.Plan
		if e = blueprintPins(ctx, tx, &check, now); e != nil {
			global = append(global, "deployment_dependencies_unavailable")
		} else if check.Token != dep.Plan.Token {
			global = append(global, "deployment_dependency_pins_changed")
		}
	case r.Blueprint != nil:
		q := *r.Blueprint
		src, e := scanBlueprint(tx.QueryRowContext(ctx, "SELECT blueprint_id,revision,definition FROM blueprint_revisions WHERE blueprint_id=? AND revision=?", q.BlueprintID, q.BlueprintRevision))
		if e != nil {
			return out, e
		}
		p, e := blueprint.Resolve(src.Definition, q)
		if e != nil {
			return out, e
		}
		out.SourceKind = "blueprint"
		out.SourceID = q.BlueprintID
		out.SourceRevision = q.BlueprintRevision
		if e = blueprintPins(ctx, tx, &p, now); e != nil {
			global = append(global, "blueprint_dependencies_unavailable")
		}
		out.SourceDigest = p.Token
		for _, v := range p.Services {
			records = append(records, FluxRecord{Definition: v.Definition})
		}
		var exists bool
		if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM blueprint_deployments WHERE id=?)", q.ID).Scan(&exists); e != nil {
			return out, e
		}
		if exists {
			global = append(global, "deployment_identity_collision")
		}
	}
	for _, rec := range records {
		if e = ctx.Err(); e != nil {
			return out, e
		}
		reasons := append([]string(nil), global...)
		reasons = append(reasons, s.localPlacementReasons(ctx, tx, rec.Definition, now)...)
		if r.Blueprint != nil {
			var collision bool
			if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM fluxes WHERE id=? UNION ALL SELECT 1 FROM flux_drafts WHERE id=?)", rec.Definition.ID, rec.Definition.ID).Scan(&collision); e != nil {
				return out, e
			}
			if collision {
				reasons = append(reasons, "flux_identity_collision")
			}
		}
		v, e := topology.Evaluate(rec.Definition, rec.Revision, nodes, r.Constraints, reasons)
		if e != nil {
			return out, e
		}
		out.Services = append(out.Services, v)
	}
	out.Token, e = pinDigest(out)
	return out, e
}
