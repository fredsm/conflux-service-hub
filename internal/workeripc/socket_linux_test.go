//go:build linux

package workeripc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnixRegistration(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires unprivileged service user")
	}
	dir, e := os.MkdirTemp("", "cfx-ipc-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "worker.sock")
	b := NewBroker(testSource)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, path, b) }()
	until := time.Now().Add(3 * time.Second)
	for {
		if i, e := os.Lstat(path); e == nil && i.Mode().Perm() == 0600 && i.Mode()&os.ModeSocket != 0 {
			break
		}
		select {
		case e := <-done:
			t.Fatal(e)
		default:
		}
		if time.Now().After(until) {
			t.Fatal("socket not ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	peer := Peer{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), PID: int32(os.Getpid())}
	p := testPlan()
	ticket, e := b.Issue(peer, p)
	if e != nil {
		t.Fatal(e)
	}
	wrong := peer
	wrong.PID++
	if _, e = Register(ctx, path, wrong, p, ticket); !errors.Is(e, ErrDenied) {
		t.Fatal("wrong core identity", e)
	}
	if s, e := Register(ctx, path, peer, p, ticket); e != nil || s.Validate(p) != nil {
		t.Fatal(s, e)
	}
	if _, e = Register(ctx, path, peer, p, ticket); !errors.Is(e, ErrDenied) {
		t.Fatal("replay", e)
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server shutdown")
	}
	if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("socket remained", e)
	}
	if e = os.WriteFile(path, []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = Serve(context.Background(), path, b); !errors.Is(e, ErrDenied) {
		t.Fatal("existing path accepted", e)
	}
	if data, e := os.ReadFile(path); e != nil || string(data) != "keep" {
		t.Fatal("existing file altered", e)
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0777); e != nil {
		t.Fatal(e)
	}
	if e = Serve(context.Background(), path, b); !errors.Is(e, ErrDenied) {
		t.Fatal("insecure directory accepted", e)
	}
}
