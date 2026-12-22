//go:build linux

package store

import (
	"context"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"path/filepath"
	"testing"
	"time"
)

func TestStage13AcquisitionCloseWaitsForReader(t *testing.T) {
	repo, e := software.OpenRepository(filepath.Join(t.TempDir(), "repo"))
	if e != nil {
		t.Fatal(e)
	}
	job, cancelJob := context.WithCancel(context.Background())
	defer cancelJob()
	m := &AcquisitionManager{repo: repo, cancel: cancelJob}
	m.wg.Add(1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if e = m.CloseContext(ctx); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	if job.Err() == nil {
		t.Fatal("remote job not cancelled")
	}
	m.wg.Done()
	if e = m.CloseContext(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e = m.CloseContext(context.Background()); e != nil {
		t.Fatal("repository closed twice", e)
	}
}
