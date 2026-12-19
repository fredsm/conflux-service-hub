package orchestrator

import (
	"context"
	"fmt"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

// ValidateReferences checks existence and type, but does not authorize use.
func (m *Manager) ValidateReferences(ctx context.Context, d flux.Definition) error {
	for _, ref := range d.SecretRefs {
		if err := m.store.ValidateVaultReference(ctx, d.ID, ref, time.Now()); err != nil {
			return fmt.Errorf("vault reference unavailable: %w", err)
		}
	}
	for _, id := range d.ResourceRefs {
		if _, err := m.store.Resource(ctx, id); err != nil {
			return fmt.Errorf("resource reference %q: %w", id, err)
		}
	}
	if err := m.store.ValidatePipelineBindings(ctx, d); err != nil { return err }
	for _, ref := range []struct{ id, kind string; revision uint64 }{{d.PolicyRef, "policy", 0}, {d.RequestPipeline, "pipeline", d.RequestPipelineRevision}, {d.ResponsePipeline, "pipeline", d.ResponsePipelineRevision}} {
		if ref.id == "" || ref.revision != 0 {
			continue
		}
		r, err := m.store.Resource(ctx, ref.id)
		if err != nil {
			return err
		}
		if r.Kind != ref.kind {
			return fmt.Errorf("reference %q must be %s", ref.id, ref.kind)
		}
	}
	return nil
}

func (m *Manager) validate(ctx context.Context, d flux.Definition) error {
	if err := d.Validate(); err != nil {
		return err
	}
	// The Core never prepares worker placements as embedded execution.
 if flux.IsWorkerRuntime(d.Runtime){if !m.WorkerExecutionAvailable(){return flux.ErrPlacement};return m.store.ValidateWorkerExecution(ctx,d)}
 if d.Runtime!=flux.Embedded{return flux.ErrPlacement}
 // A typed disabled HTTP Flux acquires no runtime capabilities. Permit
	// stopping it even if a grant has been revoked; re-enable revalidates.
	if _, err := flux.HTTPSettingsFor(d); !flux.IsFileServiceType(d.Type) && (d.Enabled || err != nil && !flux.IsDirectType(d.Type) && d.Type != flux.CDNType) {
		if err := m.ValidateReferences(ctx, d); err != nil {
			return err
		}
	}
	// Scoped HTTP factories validate their own dependencies; other types
	// continue to fail closed on unsupported references.
	_, err := m.library.PrepareContext(ctx, d)
	return err
}

func (m *Manager) SaveDraft(ctx context.Context, d flux.Definition, base uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return fmt.Errorf("orchestrator closed")
	}
	return m.store.SaveDraft(ctx, d, base)
}

// ActivateDraft uses the draft's original base revision. It cannot silently
// overwrite newer desired state. Drafts are retained for inspection.
func (m *Manager) ActivateDraft(ctx context.Context, id string) (store.FluxRecord, error) {
	rec, err := m.store.Draft(ctx, id)
	if err != nil {
		return rec, err
	}
	return m.Apply(ctx, rec.Definition, rec.Revision)
}

// Rollback creates a new desired revision using an earlier definition.
func (m *Manager) Rollback(ctx context.Context, id string, target, expected uint64) (store.FluxRecord, error) {
	rec, err := m.store.Revision(ctx, id, target)
	if err != nil {
		return rec, err
	}
	return m.Apply(ctx, rec.Definition, expected)
}
