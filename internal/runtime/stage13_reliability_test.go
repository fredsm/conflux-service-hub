package runtime

import (
	"context"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"net/http/httptest"
	"testing"
	"time"
)

type stage13FaultyInstance struct{ startPanic, stopFail bool }

func (i *stage13FaultyInstance) Start(context.Context) error {
	if i.startPanic {
		panic("private fixture")
	}
	return nil
}
func (i *stage13FaultyInstance) Stop(context.Context) error {
	if i.stopFail {
		return errors.New("cleanup failed")
	}
	return nil
}
func TestStage13QuarantineFailedCleanup(t *testing.T) {
	ctx := context.Background()
	l := NewLibrary()
	if err := l.Register(flux.Capability{ID: "test", Name: "Test", Category: "Tests"}, func(d flux.Definition) (Instance, error) {
		return &stage13FaultyInstance{startPanic: d.ID == "bad", stopFail: d.ID == "bad"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	e := NewEmbedded(l)
	bad := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "bad", Name: "Bad", Type: "test", Runtime: flux.Embedded, Enabled: true}
	if err := e.Apply(ctx, bad, 1); err == nil {
		t.Fatal("panic not detected")
	}
	st, err := e.Status(ctx, bad.ID)
	if err != nil || st.State != flux.Failed {
		t.Fatal(st, err)
	}
	if err = e.Apply(ctx, bad, 2); err == nil {
		t.Fatal("unsafe replacement")
	}
	good := bad
	good.ID = "good"
	if err = e.Apply(ctx, good, 1); err != nil {
		t.Fatal("unrelated Flux failed", err)
	}
	st, err = e.Status(ctx, good.ID)
	if err != nil || st.State != flux.Running {
		t.Fatal(st, err)
	}
	if err = e.Close(ctx); err == nil {
		t.Fatal("uncertain cleanup reported successful")
	}
}

func TestStage13CloseSealsHTTPLeases(t *testing.T) {
	ctx := context.Background()
	l := NewLibrary()
	inst := &leasedHTTP{entered: make(chan struct{}), release: make(chan struct{})}
	if err := l.Register(flux.Capability{ID: "test", Name: "Test", Category: "Tests"}, func(flux.Definition) (Instance, error) { return inst, nil }); err != nil {
		t.Fatal(err)
	}
	e := NewEmbedded(l)
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "one", Name: "One", Type: "test", Runtime: flux.Embedded, Enabled: true}
	if err := e.Apply(ctx, d, 1); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() { done <- e.DispatchHTTP("one", 1, httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil)) }()
	select {
	case <-inst.entered:
	case <-time.After(time.Second):
		t.Fatal("lease not entered")
	}
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	err := e.Close(short)
	if !errors.Is(err, context.DeadlineExceeded) {
		close(inst.release)
		t.Fatal(err)
	}
	if e.DispatchHTTP("one", 1, httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil)) {
		t.Fatal("late lease admitted")
	}
	close(inst.release)
	if !<-done {
		t.Fatal("existing request interrupted")
	}
	if err = e.Close(ctx); err != nil {
		t.Fatal(err)
	}
}
