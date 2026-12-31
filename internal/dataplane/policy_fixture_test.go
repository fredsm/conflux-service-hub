package dataplane

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"time"
)

// Test setup expresses assignment separately from policy definition.
type fixturePolicyChange struct {
	ClientID         string
	Enabled          bool
	ExpectedRevision int64
	security.PolicyDefinition
}

func putFixturePolicy(s *store.Store, ctx context.Context, a store.SessionActor, id string, c fixturePolicyChange, now time.Time) (store.AccessPolicy, error) {
	p, e := s.PutPolicy(ctx, a, id, store.PolicyChange{Enabled: c.Enabled, ExpectedRevision: c.ExpectedRevision, PolicyDefinition: c.PolicyDefinition}, now)
	if e != nil {
		return p, e
	}
	if e = s.SetClientPolicy(ctx, a, c.ClientID, id, true, now); e != nil {
		return p, e
	}
	return p, nil
}
