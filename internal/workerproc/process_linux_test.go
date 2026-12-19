//go:build linux

package workerproc

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/workeripc"
)

// Exercise the real exec path with the same dedicated entrypoint contract as
// cmd/conflux, including the socket peer PID and anonymous inherited pipes.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == ChildArgument {
		if RunChild() != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
func testSupervisor(t *testing.T, b *workeripc.Broker) (*Supervisor, string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("requires nonroot service identity")
	}
	dir, e := os.MkdirTemp("", "cfx-worker-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	path := filepath.Join(dir, "w.sock")
	ctx, cancel := context.WithTimeout(context.Background(), StartupTimeout)
	defer cancel()
	s, e := Open(ctx, path, b)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if e := s.Close(ctx); e != nil {
			t.Error(e)
		}
	})
	return s, path
}
func waitState(t *testing.T, s *Supervisor, id, want string) Status {
	t.Helper()
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) {
		v, ok := s.Status(id)
		if ok && v.State == want {
			return v
		}
		time.Sleep(10 * time.Millisecond)
	}
	v, _ := s.Status(id)
	t.Fatalf("worker %s state=%s detail=%s want=%s", id, v.State, v.Detail, want)
	return Status{}
}
func TestSupervisorLifecycle(t *testing.T) {
	b := workeripc.NewBroker(source)
	defer b.Close()
	s, path := testSupervisor(t, b)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	p := shared()
	q := dedicated("worker-single", "cdn")
	if e := s.Start(ctx, p); e != nil {
		v, _ := s.Status(p.WorkerID)
		t.Fatalf("shared: %v %+v", e, v)
	}
	if e := s.Start(ctx, q); e != nil {
		v, _ := s.Status(q.WorkerID)
		t.Fatalf("dedicated: %v %+v", e, v)
	}
	first := waitState(t, s, p.WorkerID, Ready)
	second := waitState(t, s, q.WorkerID, Ready)
	if first.PID <= 0 || second.PID <= 0 || first.PID == second.PID || first.PID == os.Getpid() || !first.Plan.Matches(p) {
		t.Fatal(first, second)
	}
	if e := s.Start(ctx, p); !errors.Is(e, ErrConflict) {
		t.Fatal("duplicate worker", e)
	}
	if e := s.Start(ctx, dedicated("worker-other", "proxy")); !errors.Is(e, ErrConflict) {
		t.Fatal("overlap", e)
	}
	group := p.Clone()
	group.WorkerID = "worker-new"
	group.Assignments = []workeripc.Assignment{{FluxID: "different", Revision: 1}}
	if e := s.Start(ctx, group); !errors.Is(e, ErrConflict) {
		t.Fatal("duplicate group", e)
	}
	first.Plan.Assignments[0].Revision = 100
	if v, _ := s.Status(p.WorkerID); !v.Plan.Matches(p) {
		t.Fatal("status changed plan")
	}
	if e := s.Stop(ctx, q.WorkerID); e != nil {
		t.Fatal(e)
	}
	waitState(t, s, q.WorkerID, Stopped)
	if _, ok := b.Registration(q.WorkerID); ok {
		t.Fatal("stopped registration remained")
	}
	if e := syscall.Kill(first.PID, syscall.SIGKILL); e != nil {
		t.Fatal(e)
	}
	waitState(t, s, p.WorkerID, Failed)
	if _, ok := b.Registration(p.WorkerID); ok {
		t.Fatal("crashed registration remained")
	}
	if e := s.Start(ctx, p); e != nil {
		t.Fatal("explicit restart", e)
	}
	waitState(t, s, p.WorkerID, Ready)
	if e := s.Close(ctx); e != nil {
		t.Fatal(e)
	}
	waitState(t, s, p.WorkerID, Stopped)
	if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("socket survived close", e)
	}
	if e := s.Start(ctx, q); !errors.Is(e, ErrClosed) {
		t.Fatal("closed supervisor started a process", e)
	}
}
func TestSupervisorRegistrationFailure(t *testing.T) {
	b := workeripc.NewBroker(func(context.Context, workeripc.Plan) (workeripc.Snapshot, error) {
		return workeripc.Snapshot{}, workeripc.ErrDenied
	})
	defer b.Close()
	s, _ := testSupervisor(t, b)
	p := dedicated("worker-denied", "proxy")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if e := s.Start(ctx, p); !errors.Is(e, ErrFailed) {
		t.Fatal(e)
	}
	waitState(t, s, p.WorkerID, Failed)
	if _, ok := b.Registration(p.WorkerID); ok {
		t.Fatal("denied registration remained")
	}
	if e := s.Start(ctx, p); !errors.Is(e, ErrFailed) {
		t.Fatal("failed assignment not reclaimed", e)
	}
}
func TestChildRejectsDirectInvocation(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot check")
	}
	ctx, cancel := context.WithTimeout(context.Background(), StartupTimeout)
	defer cancel()
	if e := exec.CommandContext(ctx, "/proc/self/exe", ChildArgument).Run(); e == nil || ctx.Err() != nil {
		t.Fatal("unprovisioned child accepted or blocked", e)
	}
}

func TestSupervisorCancelledStart(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	b := workeripc.NewBroker(func(ctx context.Context, p workeripc.Plan) (workeripc.Snapshot, error) {
		entered <- struct{}{}
		select {
		case <-release:
			return snapshot(p), nil
		case <-ctx.Done():
			return workeripc.Snapshot{}, ctx.Err()
		}
	})
	defer b.Close()
	s, _ := testSupervisor(t, b)
	p := dedicated("worker-cancel", "relay")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan error, 1)
	go func() { started <- s.Start(ctx, p) }()
	select {
	case <-entered:
	case <-time.After(StartupTimeout):
		t.Fatal("source never reached")
	}
	cancel()
	close(release)
	select {
	case e := <-started:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(StartupTimeout):
		t.Fatal("cancelled start blocked")
	}
	waitState(t, s, p.WorkerID, Stopped)
	if _, ok := b.Registration(p.WorkerID); ok {
		t.Fatal("cancelled registration remained")
	}
}
