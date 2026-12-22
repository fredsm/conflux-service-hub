package orchestrator

import (
	"context"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"path/filepath"
	"testing"
	"time"
)

type retryInstance struct{ fail bool }

func (i *retryInstance) Start(context.Context) error {
	if i.fail {
		return errors.New("transient")
	}
	return nil
}
func (i *retryInstance) Stop(context.Context) error { return nil }
func TestStage13EmbeddedRecovery(t *testing.T) {
	ctx := context.Background()
	s, e := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	l := runtime.NewLibrary()
	attempts := 0
	fail := true
	if e = l.Register(flux.Capability{ID: "test", Name: "Test", Category: "Tests"}, func(d flux.Definition) (runtime.Instance, error) { attempts++; return &retryInstance{fail: fail}, nil }); e != nil {
		t.Fatal(e)
	}
	m := New(s, l)
	defer m.Close(ctx)
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "test-flux", Name: "Test", Type: "test", Runtime: flux.Embedded, Enabled: true}
	rec, e := m.Apply(ctx, d, 0)
	if e == nil || rec.Revision != 1 {
		t.Fatal(rec, e)
	}
	now := time.Now()
	if e = m.ReconcileEmbedded(ctx, now); e == nil {
		t.Fatal("expected retry failure")
	}
	before := attempts
	fail = false
	if e = m.ReconcileEmbedded(ctx, now.Add(time.Second)); e != nil || attempts != before {
		t.Fatal("backoff bypass", e, attempts)
	}
	if e = m.ReconcileEmbedded(ctx, now.Add(6*time.Second)); e != nil {
		t.Fatal(e)
	}
	views, e := m.List(ctx)
	if e != nil || len(views) != 1 || views[0].Observed.Revision != 1 || views[0].Observed.State != flux.Running || views[0].ReconcileFailed {
		t.Fatal(views, e)
	}
	// Replacement failure leaves the old running instance undisturbed.
	fail = true
	d.Name = "Replacement"
	if _, e = m.Apply(ctx, d, 1); e == nil {
		t.Fatal("expected replacement failure")
	}
	fail = false
	before = attempts
	if e = m.ReconcileEmbedded(ctx, now.Add(time.Minute)); e != nil || attempts != before {
		t.Fatal("retried running replacement", e, attempts)
	}
}
