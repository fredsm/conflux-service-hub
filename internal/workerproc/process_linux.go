//go:build linux

package workerproc

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/workeripc"
)

const ChildArgument = "--worker-bootstrap"

func selfPeer() workeripc.Peer {
	return workeripc.Peer{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), PID: int32(os.Getpid())}
}

// Launches only the currently executing Core binary, not a path or command
// selected by a Flux or manager. The two pipes are inherited as fd 3 and 4.
// The control pipe is also a parent-death lifeline. No tickets, config or
// inherited Core environment appear in argv or environment.
func runProcess(ctx context.Context, path string, b *workeripc.Broker, p workeripc.Plan, pid func(int), ready func(string) bool) (detail string) {
	if os.Geteuid() == 0 || ctx.Err() != nil {
		return "launch_denied"
	}
	dir, e := os.MkdirTemp(filepath.Dir(path), "w-")
	if e != nil {
		return "dispatch_directory_failed"
	}
	dispatchPath := filepath.Join(dir, "d.sock")
	defer func() {
		if i, e := os.Lstat(dispatchPath); e == nil && i.Mode()&os.ModeSocket != 0 {
			_ = os.Remove(dispatchPath)
		}
		_ = os.Remove(dir)
	}()
	if len(dispatchPath) >= 108 {
		return "dispatch_path_too_long"
	}
	childRead, parentWrite, e := os.Pipe()
	if e != nil {
		return "pipe_failed"
	}
	defer childRead.Close()
	defer parentWrite.Close()
	parentRead, childWrite, e := os.Pipe()
	if e != nil {
		return "pipe_failed"
	}
	defer parentRead.Close()
	defer childWrite.Close()
	cmd := exec.Command("/proc/self/exe", ChildArgument)
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{childRead, childWrite}
	if e = cmd.Start(); e != nil {
		return "launch_failed"
	}
	// Close the parent's copies of child-only pipe descriptors immediately.
	_ = childRead.Close()
	_ = childWrite.Close()
	pid(cmd.Process.Pid)
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	reaped := false
	defer func() {
		_ = parentWrite.Close()
		if reaped {
			return
		}
		timer := time.NewTimer(ShutdownGrace)
		defer timer.Stop()
		select {
		case <-exited:
		case <-timer.C:
			_ = cmd.Process.Kill()
			<-exited
			if ctx.Err() != nil {
				detail = "forced_stop"
			}
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = parentWrite.Close(); _ = parentRead.Close() })
	defer stop()
	peer := selfPeer()
	peer.PID = int32(cmd.Process.Pid)
	if ctx.Err() != nil {
		return "launch_cancelled"
	}
	ticket, e := b.Issue(peer, p)
	if e != nil {
		return "ticket_denied"
	}
	defer b.Revoke(p.WorkerID)
	deadline := time.Now().Add(StartupTimeout)
	if parentWrite.SetWriteDeadline(deadline) != nil || parentRead.SetReadDeadline(deadline) != nil {
		return "pipe_failed"
	}
	e = workeripc.WriteLaunch(parentWrite, workeripc.Launch{Version: workeripc.Version, Core: selfPeer(), Socket: path, DispatchSocket: dispatchPath, Plan: p, Ticket: ticket})
	ticket = ""
	if e != nil {
		return "bootstrap_failed"
	}
	if e = workeripc.ReadReady(parentRead, p); e != nil {
		return "registration_failed"
	}
	_ = parentRead.Close()
	registration, ok := b.Registration(p.WorkerID)
	if !ok || registration.Peer != peer || !registration.Plan.Matches(p) {
		return "registration_failed"
	}
	// If the process already exited, don't report it ready.
	select {
	case <-exited:
		reaped = true
		return "unexpected_exit"
	default:
	}
	if !ready(dispatchPath) {
		return "launch_cancelled"
	}
	select {
	case <-ctx.Done():
		return ""
	case <-exited:
		reaped = true
		return "unexpected_exit"
	}
}

// pipeFile requires an inherited anonymous pipe, not a file, socket or tty.
// Nonblocking descriptors let Go enforce bounded bootstrap deadlines.
func pipeFile(fd int, name string) (*os.File, error) {
	var info syscall.Stat_t
	if syscall.Fstat(fd, &info) != nil || info.Mode&syscall.S_IFMT != syscall.S_IFIFO {
		return nil, workeripc.ErrDenied
	}
	target, e := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if e != nil || !strings.HasPrefix(target, "pipe:[") || !strings.HasSuffix(target, "]") {
		return nil, workeripc.ErrDenied
	}
	if syscall.SetNonblock(fd, true) != nil {
		return nil, workeripc.ErrDenied
	}
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		return nil, workeripc.ErrDenied
	}
	return f, nil
}

// RunChild is called before Core flag/env processing, listener creation, or
// database/Vault initialization. This staged mode accepts no other arguments.
func RunChild() error {
	if os.Geteuid() == 0 {
		return workeripc.ErrDenied
	}
	control, e := pipeFile(3, "worker-control")
	if e != nil {
		return e
	}
	defer control.Close()
	ack, e := pipeFile(4, "worker-ready")
	if e != nil {
		return e
	}
	defer ack.Close()
	deadline := time.Now().Add(StartupTimeout)
	if control.SetReadDeadline(deadline) != nil || ack.SetWriteDeadline(deadline) != nil {
		return workeripc.ErrUnavailable
	}
	l, e := workeripc.ReadLaunch(control)
	if e != nil {
		return e
	}
	// The expected Core must be the actual parent, under the current staged
	// same-service-account execution model. The socket authenticates it too.
	if l.Core.PID != int32(os.Getppid()) || l.Core.UID != uint32(os.Geteuid()) || l.Core.GID != uint32(os.Getegid()) {
		return workeripc.ErrDenied
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	snap, e := workeripc.Register(ctx, l.Socket, l.Core, l.Plan, l.Ticket)
	cancel()
	l.Ticket = ""
	if e != nil {
		return e
	}
	r, e := NewRuntime(l.Plan, snap)
	if e != nil {
		return e
	}
	defer r.Close()
	for _, f := range snap.Fluxes {
		clear(f.Definition)
		clear(f.Pins)
	}
	executionAllowed := snap.Limits == nil || snap.Limits.MemoryBytes == 0 && snap.Limits.CPUQuotaPercent == 0
	snap = workeripc.Snapshot{}
	if l.DispatchSocket == "" {
		return workeripc.ErrDenied
	}
	dispatch, e := newDispatchRuntime(r, l.Plan, executionAllowed)
	if e != nil {
		return e
	}
	defer dispatch.Close()
	life, stopDispatch := context.WithCancel(context.Background())
	defer stopDispatch()
	bound := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- workeripc.ServeDispatch(life, l.DispatchSocket, l.Core, bound, dispatch.Handle) }()
	select {
	case <-bound:
	case <-done:
		return workeripc.ErrUnavailable
	case <-time.After(time.Until(deadline)):
		return workeripc.ErrUnavailable
	}
	// Listener failure also closes the control reader and terminates the child.
	listenerExited := make(chan struct{})
	go func() { <-done; close(listenerExited); _ = control.Close() }()
	defer func() { stopDispatch(); <-listenerExited }()
	if e = workeripc.WriteReady(ack, l.Plan); e != nil {
		return e
	}
	_ = ack.Close()
	if control.SetReadDeadline(time.Time{}) != nil {
		return workeripc.ErrUnavailable
	}
	// EOF is the only valid lifetime command. Parent death releases its sole
	// writer even if the Core crashes. Any additional byte is a protocol error.
	var unexpected [1]byte
	n, e := control.Read(unexpected[:])
	if n == 0 && errors.Is(e, io.EOF) {
		return nil
	}
	return workeripc.ErrProtocol
}

func childPeer(pid int) workeripc.Peer { p := selfPeer(); p.PID = int32(pid); return p }
