package core

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestStage13ShutdownPreservesStoreUntilTasksExit(t *testing.T) {
	ctx := context.Background()
	a, err := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	a.recoveryDone = make(chan struct{})
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err = a.CloseContext(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if err = a.Store.Health(ctx); err != nil {
		t.Fatal("closed live store", err)
	}
	close(a.recoveryDone)
	if err = a.CloseContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err = a.CloseContext(ctx); err != nil {
		t.Fatal("not idempotent", err)
	}
}
