package software

import (
	"context"
	"crypto/ed25519"
	"time"
)

type LifecycleJournal struct {
	Sequence uint64            `json:"sequence"`
	Active   *InstallPlan      `json:"active,omitempty"`
	Pending  *LifecycleRequest `json:"pending,omitempty"`
	Receipt  *LifecycleReceipt `json:"receipt,omitempty"`
}
type lifecycleBackend interface {
	Prepare(context.Context, InstallPlan) error
	Stop(context.Context) error
	Select(*InstallPlan) error
	StartHealthy(context.Context, InstallPlan) error
	Guard() error
	Save(LifecycleJournal) error
}

func samePlan(a, b *InstallPlan) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	// Historic plans must be the exact immutable plan, not merely the digest.
	return a.DeploymentID == b.DeploymentID && a.Revision == b.Revision && planHash(*a) == planHash(*b)
}
func planHash(p InstallPlan) string { return LifecycleRequest{Plan: p}.Hash() }
func runLifecycle(ctx context.Context, b lifecycleBackend, j LifecycleJournal, req LifecycleRequest, t InstallTarget, key ed25519.PrivateKey) (LifecycleReceipt, error) {
	return runLifecycleAdmitted(ctx, b, j, req, t, key, false, nil)
}

func runLifecycleAdmitted(ctx context.Context, b lifecycleBackend, j LifecycleJournal, req LifecycleRequest, t InstallTarget, key ed25519.PrivateKey, recoverOnly bool, admit func(context.Context) error) (LifecycleReceipt, error) {
	if req.CheckTarget(t) != nil {
		return LifecycleReceipt{}, ErrInvalid
	}
	if j.Pending != nil {
		if j.Pending.Hash() != req.Hash() || j.Sequence != req.Sequence {
			return LifecycleReceipt{}, ErrBusy
		}
		return recoverLifecycle(b, j, req, key)
	}
	if j.Receipt != nil && j.Sequence == req.Sequence {
		if j.Receipt.Verify(req, t) != nil {
			return LifecycleReceipt{}, ErrInvalid
		}
		return *j.Receipt, nil
	}
	if req.Sequence != j.Sequence+1 || !samePlan(j.Active, req.Previous) {
		return LifecycleReceipt{}, ErrInvalid
	}
	// A recovery-only claim can consume an unstarted sequence without changing
	// the application. The receipt makes no current health assertion.
	if recoverOnly {
		if e := b.Guard(); e != nil {
			return LifecycleReceipt{}, e
		}
		r, e := SignLifecycleReceipt(req, "cancelled", nil, key)
		if e != nil {
			return r, e
		}
		j.Sequence = req.Sequence
		j.Receipt = &r
		if e = b.Save(j); e != nil {
			return LifecycleReceipt{}, e
		}
		return r, nil
	}
	allowed := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := b.Guard(); e != nil {
			return e
		}
		if admit != nil {
			return admit(ctx)
		}
		return nil
	}
	// Preflight both versions before stopping an existing healthy application.
	if e := b.Prepare(ctx, req.Plan); e != nil {
		return LifecycleReceipt{}, e
	}
	if req.Previous != nil {
		if e := b.Prepare(ctx, *req.Previous); e != nil {
			return LifecycleReceipt{}, e
		}
	}
	if e := allowed(); e != nil {
		return LifecycleReceipt{}, e
	}
	j.Sequence = req.Sequence
	j.Pending = &req
	j.Receipt = nil
	if e := b.Save(j); e != nil {
		return LifecycleReceipt{}, e
	}
	if e := allowed(); e == nil {
		if e = b.Stop(ctx); e == nil && allowed() == nil {
			if e = b.Select(&req.Plan); e == nil && allowed() == nil {
				if e = b.StartHealthy(ctx, req.Plan); e == nil {
					if e = allowed(); e == nil {
						return finishLifecycle(b, j, req, "healthy", &req.Plan, key)
					}
				}
			}
		}
	}
	return recoverLifecycle(b, j, req, key)
}
func recoverLifecycle(b lifecycleBackend, j LifecycleJournal, req LifecycleRequest, key ed25519.PrivateKey) (LifecycleReceipt, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if e := b.Stop(ctx); e == nil && b.Guard() == nil {
		if req.Previous == nil {
			if b.Select(nil) == nil {
				return finishLifecycle(b, j, req, "failed", nil, key)
			}
		} else if b.Prepare(ctx, *req.Previous) == nil && b.Select(req.Previous) == nil && b.StartHealthy(ctx, *req.Previous) == nil && b.Guard() == nil {
			return finishLifecycle(b, j, req, "rolled-back", req.Previous, key)
		}
	}
	// Do not assert health; keep durable pending record for explicit same-request recovery.
	_ = b.Stop(ctx)
	r, e := SignLifecycleReceipt(req, "recovery-required", nil, key)
	if e != nil {
		return r, e
	}
	j.Receipt = &r
	if e = b.Save(j); e != nil {
		return LifecycleReceipt{}, e
	}
	return r, nil
}
func finishLifecycle(b lifecycleBackend, j LifecycleJournal, req LifecycleRequest, status string, active *InstallPlan, key ed25519.PrivateKey) (LifecycleReceipt, error) {
	var ref *PlanRef
	if active != nil {
		v := active.Ref()
		ref = &v
	}
	r, e := SignLifecycleReceipt(req, status, ref, key)
	if e != nil {
		return r, e
	}
	j.Active = active
	j.Pending = nil
	j.Receipt = &r
	if e = b.Save(j); e != nil {
		return LifecycleReceipt{}, e
	}
	return r, nil
}
