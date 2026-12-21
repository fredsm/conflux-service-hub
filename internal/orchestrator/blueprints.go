package orchestrator

import (
	"context"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/blueprint"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

type BlueprintActivation struct {
	Deployment store.BlueprintDeployment `json:"deployment"`
	Failed     []string                  `json:"failed,omitempty"`
}

// InstantiateBlueprint never executes arbitrary Blueprint content. The
// ordinary runtime validates each resolved Flux; the store repeats all
// transactional admission before committing desired state and ownership.
func (m *Manager) InstantiateBlueprint(ctx context.Context, a store.SessionActor, r blueprint.ResolveRequest, token string, now time.Time) (BlueprintActivation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out BlueprintActivation
	if m.closed {
		return out, ErrActivation
	}
	p, e := m.store.PreviewBlueprintDeployment(ctx, a, r, now)
	if e != nil {
		return out, e
	}
	if p.Token != token {
		return out, store.ErrConflict
	}
	for _, v := range p.Services {
		if e = m.ValidateManaged(ctx, v.Definition); e != nil {
			return out, e
		}
	}
	out.Deployment, e = m.store.CommitBlueprintDeployment(ctx, a, r, token, now)
	if e != nil {
		return out, e
	}
	for _, v := range out.Deployment.Plan.Services {
		d := v.Definition
		e = m.applyRevision(ctx, d, 1)
		m.failures[d.ID] = e != nil
		m.Events.Record("orchestrator", d.ID, "blueprint.apply", e == nil)
		if e != nil {
			out.Failed = append(out.Failed, d.ID)
		}
	}
	if len(out.Failed) > 0 {
		return out, ErrActivation
	}
	return out, nil
}
