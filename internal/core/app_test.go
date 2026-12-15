package core

import (
	"context"
	"path/filepath"
	"testing"
)

func TestLifecycle(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "conflux.db")
	for i := 0; i < 2; i++ {
		a, err := Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Store.Health(ctx); err != nil {
			t.Fatal(err)
		}
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
