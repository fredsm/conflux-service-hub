package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

type BlueprintDeployment struct {
	ID       string         `json:"id"`
	Revision uint64         `json:"revision"`
	Plan     blueprint.Plan `json:"plan"`
}

type BlueprintOwner struct {
	DeploymentID string `json:"deployment_id"`
	ServiceKey   string `json:"service_key"`
}

func checkUnownedFlux(ctx context.Context, tx *sql.Tx, id string) error {
	var owned bool
	if e := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM blueprint_flux_owners WHERE flux_id=?)", id).Scan(&owned); e != nil {
		return e
	}
	if owned {
		return ErrConflict
	}
	return nil
}

func (s *Store) BlueprintFluxOwner(ctx context.Context, id string) (BlueprintOwner, error) {
	var out BlueprintOwner
	e := s.db.QueryRowContext(ctx, "SELECT deployment_id,service_key FROM blueprint_flux_owners WHERE flux_id=?", id).Scan(&out.DeploymentID, &out.ServiceKey)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrNotFound
	}
	return out, e
}

func scanBlueprintDeployment(row interface{ Scan(...any) error }) (BlueprintDeployment, error) {
	var out BlueprintDeployment
	var raw []byte
	var bid string
	var brev uint64
	if e := row.Scan(&out.ID, &out.Revision, &bid, &brev, &raw); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return out, ErrNotFound
		}
		return out, e
	}
	if len(raw) > blueprint.MaxPlanBytes || json.Unmarshal(raw, &out.Plan) != nil || out.Plan.Request.ID != out.ID || out.Plan.Request.BlueprintID != bid || out.Plan.Request.BlueprintRevision != brev || out.Revision == 0 {
		return BlueprintDeployment{}, blueprint.ErrInvalid
	}
	token := out.Plan.Token
	if token == "" || out.Plan.Seal() != nil || out.Plan.Token != token {
		return BlueprintDeployment{}, blueprint.ErrInvalid
	}
	return out, nil
}

func (s *Store) BlueprintDeployment(ctx context.Context, id string) (BlueprintDeployment, error) {
	return scanBlueprintDeployment(s.db.QueryRowContext(ctx, "SELECT id,revision,blueprint_id,blueprint_revision,definition FROM blueprint_deployments WHERE id=?", id))
}

func (s *Store) BlueprintDeploymentRevision(ctx context.Context, id string, rev uint64) (BlueprintDeployment, error) {
	return scanBlueprintDeployment(s.db.QueryRowContext(ctx, "SELECT deployment_id,revision,blueprint_id,blueprint_revision,definition FROM blueprint_deployment_revisions WHERE deployment_id=? AND revision=?", id, rev))
}

func (s *Store) ListBlueprintDeployments(ctx context.Context, after string, limit int) ([]BlueprintDeployment, error) {
	rows, e := s.db.QueryContext(ctx, "SELECT id,revision,blueprint_id,blueprint_revision,definition FROM blueprint_deployments WHERE id>? ORDER BY id LIMIT ?", after, boundedLimit(limit))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []BlueprintDeployment{}
	for rows.Next() {
		r, e := scanBlueprintDeployment(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func pinDigest(v any) (string, error) {
	raw, e := json.Marshal(v)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Pin only metadata, never decrypted Vault values, and walk the managed
// resource links explicitly. A plan is not permission to use a dependency.
func blueprintPins(ctx context.Context, tx *sql.Tx, p *blueprint.Plan, now time.Time) error {
	pins := map[blueprint.Pin]bool{}
	add := func(kind, id string, rev uint64, v any) error {
		digest, e := pinDigest(v)
		if e != nil {
			return e
		}
		pins[blueprint.Pin{Kind: kind, ID: id, Revision: rev, Digest: digest}] = true
		if len(pins) > blueprint.MaxPins {
			return blueprint.ErrInvalid
		}
		return nil
	}
	seen := map[string]string{}
	var resource func(string, string) error
	resource = func(id, want string) error {
		if id == "" {
			return blueprint.ErrInvalid
		}
		if kind, ok := seen[id]; ok {
			if want != "" && kind != want {
				return blueprint.ErrInvalid
			}
			return nil
		}
		// Published pipelines are stored in a separate registry. A named
		// requirement pins the head; a Flux binding separately pins its revision.
		if want == "pipeline" {
			rev, e := pipelineHead(ctx, tx, id)
			if e != nil {
				return e
			}
			if rev == 0 {
				return ErrNotFound
			}
			r, e := pipelineRevision(ctx, tx, id, rev)
			if e != nil {
				return e
			}
			seen[id] = want
			return add("pipeline-head", id, rev, r)
		}
		var raw []byte
		if e := tx.QueryRowContext(ctx, "SELECT definition FROM resources WHERE id=?", id).Scan(&raw); e != nil {
			if errors.Is(e, sql.ErrNoRows) {
				return ErrNotFound
			}
			return e
		}
		var meta struct {
			ID   string
			Kind string
		}
		if json.Unmarshal(raw, &meta) != nil || meta.ID != id || meta.Kind == "" || want != "" && meta.Kind != want {
			return blueprint.ErrInvalid
		}
		seen[id] = meta.Kind
		r, e := getConnectivity(ctx, tx, id)
		if errors.Is(e, ErrNotFound) {
			return add("resource", id, 0, json.RawMessage(raw))
		}
		if e != nil {
			return e
		}
		if e = add("resource", id, uint64(r.Revision), r.Definition); e != nil {
			return e
		}
		for _, ref := range r.Definition.ProfileReferences() {
			if e = resource(ref.ID, ref.Kind); e != nil {
				return e
			}
		}
		if r.Definition.FileShare != nil {
			if e = resource(r.Definition.FileShare.StorageID, "storage"); e != nil {
				return e
			}
		}
		for _, ref := range r.Definition.VaultReferences() {
			key, ok := ref.ID()
			if !ok {
				return blueprint.ErrInvalid
			}
			v, e := getVault(ctx, tx, key)
			if e != nil {
				return e
			}
			if restrictedVaultKind(v.Type) || !v.Enabled || v.ExpiresAt != nil && *v.ExpiresAt <= now.Unix() || ref.Version > v.Version {
				return blueprint.ErrInvalid
			}
			if e = add("tls-material", key, uint64(ref.Version), v); e != nil {
				return e
			}
		}
		return nil
	}
	for _, r := range p.Resources {
		if e := resource(r.ID, r.Kind); e != nil {
			return e
		}
	}
	for _, s := range p.Services {
		d := s.Definition
		if e := validateManagedDraftDependencies(ctx, tx, d, now); e != nil {
			return e
		}
		for _, id := range d.ResourceRefs {
			if e := resource(id, ""); e != nil {
				return e
			}
		}
		if d.PolicyRef != "" {
			if e := resource(d.PolicyRef, "policy"); e != nil {
				return e
			}
		}
		for _, v := range []struct {
			id  string
			rev uint64
		}{{d.RequestPipeline, d.RequestPipelineRevision}, {d.ResponsePipeline, d.ResponsePipelineRevision}} {
			if v.id == "" {
				continue
			}
			if v.rev == 0 {
				if e := resource(v.id, "pipeline"); e != nil {
					return e
				}
				continue
			}
			r, e := pipelineRevision(ctx, tx, v.id, v.rev)
			if e != nil {
				return e
			}
			if e = add("pipeline", v.id, v.rev, r); e != nil {
				return e
			}
		}
		if d.WorkerGroup != "" {
			r, e := scanWorkerGroup(tx.QueryRowContext(ctx, "SELECT id,revision,definition FROM worker_groups WHERE id=?", d.WorkerGroup))
			if e != nil {
				return e
			}
			if e = add("worker-group", d.WorkerGroup, r.Revision, r.Definition); e != nil {
				return e
			}
		}
		for _, ref := range d.SecretRefs {
			r, e := validateVaultReference(ctx, tx, d.ID, ref, now)
			if e != nil {
				return e
			}
			if e = add("vault-reference", r.ID, uint64(r.Revision), r); e != nil {
				return e
			}
		}
	}
	p.Pins = make([]blueprint.Pin, 0, len(pins))
	for v := range pins {
		p.Pins = append(p.Pins, v)
	}
	return p.Seal()
}

// Deployment preview and application share a transaction. Preview runs the
// same inserts and cross-Flux capacity checks and rolls back every write.
func (s *Store) blueprintDeploymentTx(ctx context.Context, tx *sql.Tx, a SessionActor, r blueprint.ResolveRequest, now time.Time) (blueprint.Plan, error) {
	var p blueprint.Plan
	if r.Validate() != nil {
		return p, blueprint.ErrInvalid
	}
	if _, e := requireActor(ctx, tx, a, security.BlueprintWrite, true, now); e != nil {
		return p, e
	}
	if _, e := requireActor(ctx, tx, a, security.FluxWrite, true, now); e != nil {
		return p, e
	}
	var n int
	if e := tx.QueryRowContext(ctx, "SELECT count(*) FROM blueprint_deployments").Scan(&n); e != nil {
		return p, e
	}
	if n >= blueprint.MaxDeployments {
		return p, ErrConflict
	}
	var exists bool
	if e := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM blueprint_deployments WHERE id=?)", r.ID).Scan(&exists); e != nil {
		return p, e
	}
	if exists {
		return p, ErrConflict
	}
	src, e := scanBlueprint(tx.QueryRowContext(ctx, "SELECT blueprint_id,revision,definition FROM blueprint_revisions WHERE blueprint_id=? AND revision=?", r.BlueprintID, r.BlueprintRevision))
	if e != nil {
		return p, e
	}
	p, e = blueprint.Resolve(src.Definition, r)
	if e != nil {
		return p, e
	}
	// Neither existing Fluxes nor drafts can be silently adopted or replaced.
	for _, v := range p.Services {
		if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM fluxes WHERE id=? UNION ALL SELECT 1 FROM flux_drafts WHERE id=?)", v.Definition.ID, v.Definition.ID).Scan(&exists); e != nil {
			return p, e
		}
		if exists {
			return p, ErrConflict
		}
	}
	if e = blueprintPins(ctx, tx, &p, now); e != nil {
		return p, e
	}
	for _, v := range p.Services {
		if _, e = s.saveFluxTx(ctx, tx, v.Definition, 0, now); e != nil {
			return p, e
		}
	}
	return p, nil
}

func (s *Store) PreviewBlueprintDeployment(ctx context.Context, a SessionActor, r blueprint.ResolveRequest, now time.Time) (blueprint.Plan, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return blueprint.Plan{}, e
	}
	defer tx.Rollback()
	return s.blueprintDeploymentTx(ctx, tx, a, r, now)
}

// CommitBlueprintDeployment recomputes the plan from the source, compares the
// exact preview token, and claims all new Fluxes in the same transaction.
func (s *Store) CommitBlueprintDeployment(ctx context.Context, a SessionActor, r blueprint.ResolveRequest, token string, now time.Time) (BlueprintDeployment, error) {
	var out BlueprintDeployment
	if len(token) != 64 {
		return out, ErrConflict
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	p, e := s.blueprintDeploymentTx(ctx, tx, a, r, now)
	if e != nil {
		return out, e
	}
	if p.Token != token {
		return out, ErrConflict
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > blueprint.MaxPlanBytes {
		return out, blueprint.ErrInvalid
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO blueprint_deployments(id,revision,blueprint_id,blueprint_revision,definition) VALUES(?,1,?,?,?)", r.ID, r.BlueprintID, r.BlueprintRevision, raw); e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO blueprint_deployment_revisions(deployment_id,revision,blueprint_id,blueprint_revision,definition) VALUES(?,1,?,?,?)", r.ID, r.BlueprintID, r.BlueprintRevision, raw); e != nil {
		return out, e
	}
	for _, v := range p.Services {
		if _, e = tx.ExecContext(ctx, "INSERT INTO blueprint_flux_owners(flux_id,deployment_id,service_key) VALUES(?,?,?)", v.Definition.ID, r.ID, v.Key); e != nil {
			return out, e
		}
	}
	if e = audit(ctx, tx, now, "human", a.UserID, "blueprint.instantiate", r.ID, "success"); e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		return out, e
	}
	return BlueprintDeployment{ID: r.ID, Revision: 1, Plan: p}, nil
}
