//go:build linux

package ingress

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == ChildArgument {
		if RunChild() != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
func address(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}
func start(t *testing.T, addr string) OwnerListener {
	t.Helper()
	if !Supported() {
		t.Skip("unprivileged Linux required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	l, e := Listen(ctx, "tcp4", addr)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		_ = l.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if e := l.Wait(ctx); e != nil {
			t.Error(e)
		}
	})
	return l
}
func TestIndependentAcceptAndIdle(t *testing.T) {
	l := start(t, address(t))
	if l.PID() <= 0 || l.PID() == os.Getpid() {
		t.Fatal("not independent", l.PID())
	}
	done := make(chan error, 1)
	go func() {
		conn, e := l.Accept()
		if e != nil {
			done <- e
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if conn.LocalAddr().String() != l.Addr().String() {
			done <- ErrProtocol
			return
		}
		var buf [4]byte
		if _, e = io.ReadFull(conn, buf[:]); e != nil {
			done <- e
			return
		}
		if string(buf[:]) != "ping" {
			done <- ErrProtocol
			return
		}
		_, e = conn.Write([]byte("pong"))
		done <- e
	}()
	// Idle leases must not terminate a healthy waiting owner.
	time.Sleep(AcceptLease + 150*time.Millisecond)
	client, e := net.DialTimeout("tcp", l.Addr().String(), 3*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e = client.Write([]byte("ping")); e != nil {
		t.Fatal(e)
	}
	var buf [4]byte
	if _, e = io.ReadFull(client, buf[:]); e != nil || string(buf[:]) != "pong" {
		t.Fatal(string(buf[:]), e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	// A second independent connection proves accept credits are reusable.
	pending := make(chan error, 1)
	go func() {
		conn, e := l.Accept()
		if conn != nil {
			_ = conn.Close()
		}
		pending <- e
	}()
	_ = l.Close()
	select {
	case e := <-pending:
		if e == nil {
			t.Fatal("accept remained open")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("accept stuck")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if e = l.Wait(ctx); e != nil {
		t.Fatal(e)
	}
	if c, e := net.DialTimeout("tcp", l.Addr().String(), 300*time.Millisecond); e == nil {
		_ = c.Close()
		t.Fatal("port still bound")
	}
}
func TestIndependentOwnerCrashAndBindConflict(t *testing.T) {
	addr := address(t)
	l := start(t, addr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if second, e := Listen(ctx, "tcp4", addr); e == nil {
		_ = second.Close()
		t.Fatal("duplicate bind succeeded")
	}
	pending := make(chan error, 1)
	go func() {
		conn, e := l.Accept()
		if conn != nil {
			_ = conn.Close()
		}
		pending <- e
	}()
	if e := syscall.Kill(l.PID(), syscall.SIGKILL); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-pending:
		if e == nil {
			t.Fatal("owner exit missed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("crash not detected")
	}
	if e := l.Wait(ctx); e != nil {
		t.Fatal(e)
	}
	next, e := Listen(ctx, "tcp4", addr)
	if e != nil {
		t.Fatal("replacement", e)
	}
	defer func() { _ = next.Close(); _ = next.Wait(ctx) }()
	if next.PID() == l.PID() {
		t.Fatal("unexpected PID reuse")
	}
}
func TestChannelAuthenticationAndUnexpectedRights(t *testing.T) {
	if !Supported() {
		t.Skip("unprivileged Linux required")
	}
	left, right, e := socketPair()
	if e != nil {
		t.Fatal(e)
	}
	defer left.Close()
	defer right.Close()
	a, e := unixConn(left)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := unixConn(right)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(3 * time.Second))
	_ = b.SetDeadline(time.Now().Add(3 * time.Second))
	peer := credentials(os.Getpid())
	wrong := peer
	wrong.Pid++
	f, e := os.Open(os.DevNull)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = send(a, accepted, "", int(f.Fd())); e != nil {
		t.Fatal(e)
	}
	if p, e := receive(b, wrong); !errors.Is(e, ErrProtocol) || p.fd >= 0 {
		p.close()
		t.Fatal("wrong credentials accepted", e)
	}
	if e = send(a, accepted, "", int(f.Fd())); e != nil {
		t.Fatal(e)
	}
	p, e := receive(b, peer)
	if e != nil {
		t.Fatal(e)
	}
	if p.fd < 0 {
		t.Fatal("fd absent")
	}
	destination, _ := validateAddress("tcp4", "127.0.0.1:443")
	if conn, e := acceptedConn(p.fd, destination); e == nil {
		_ = conn.Close()
		t.Fatal("not a TCP connection")
	}
	if e = send(a, idle, "", -1); e != nil {
		t.Fatal(e)
	}
	p, e = receive(b, peer)
	if e != nil || p.kind != idle || p.fd >= 0 {
		p.close()
		t.Fatal(p, e)
	}
}
func TestUnprovisionedChildFails(t *testing.T) {
	if !Supported() {
		t.Skip("unprivileged Linux required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), BootstrapTimeout)
	defer cancel()
	if e := exec.CommandContext(ctx, "/proc/self/exe", ChildArgument).Run(); e == nil || ctx.Err() != nil {
		t.Fatal("unprovisioned child accepted or blocked", e)
	}
}

// A live but wedged process must be treated as unavailable, then reaped.
func TestStalledOwnerIsReaped(t *testing.T) {
	l := start(t, address(t))
	if err := syscall.Kill(l.PID(), syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	pending := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if conn != nil {
			_ = conn.Close()
		}
		pending <- err
	}()
	select {
	case err := <-pending:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal("stalled owner was not rejected", err)
		}
	case <-time.After(ExchangeTimeout + 2*time.Second):
		t.Fatal("stalled owner blocked accept")
	}
	ctx, cancel := context.WithTimeout(context.Background(), ShutdownGrace+3*time.Second)
	defer cancel()
	if err := l.Wait(ctx); err != nil {
		t.Fatal("stalled owner not reaped", err)
	}
}
