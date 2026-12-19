//go:build linux

package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/workerproc"
)

func TestCoreOwnsOptInWorkerSupervisor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("unprivileged Core required")
	}
	ctx := context.Background()
	dir, e := os.MkdirTemp("", "cfx-core-worker-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(dir)
	path := filepath.Join(dir, "w.sock")
	a, e := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	closed := false
	defer func() {
		if !closed {
			_ = a.Close()
		}
	}()
	if a.workerSupervisor != nil {
		t.Fatal("worker supervisor started by default")
	}
	if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("unexpected socket", e)
	}
	s, e := a.OpenWorkerSupervisor(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	if len(s.List()) != 0 {
		t.Fatal("unexpected workers")
	}
	if _, e = a.OpenWorkerSupervisor(ctx, path); !errors.Is(e, workerproc.ErrConflict) {
		t.Fatal("duplicate supervisor", e)
	}
	e = a.Close()
	closed = true
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("worker socket remained", e)
	}
	if _, e = a.OpenWorkerSupervisor(ctx, path); !errors.Is(e, workerproc.ErrConflict) {
		t.Fatal("supervisor reopened after close", e)
	}
}
