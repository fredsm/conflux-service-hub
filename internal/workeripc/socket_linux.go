//go:build linux

package workeripc

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

func socketPeer(conn *net.UnixConn) (Peer, error) {
	raw, e := conn.SyscallConn()
	if e != nil {
		return Peer{}, ErrDenied
	}
	var cred *syscall.Ucred
	var inner error
	if e = raw.Control(func(fd uintptr) {
		cred, inner = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); e != nil || inner != nil || cred == nil {
		return Peer{}, ErrDenied
	}
	return Peer{UID: cred.Uid, GID: cred.Gid, PID: cred.Pid}, nil
}

func socketPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && len(path) < 108 && filepath.Base(path) != "." && filepath.Base(path) != "/"
}

// checkDirectory accepts a private 0700 directory or a group-traversable
// 0750 directory owned by the Core service user. No symlink or writable
// ancestor (except root-owned sticky directories such as /tmp) is allowed.
func checkDirectory(path string) (os.FileInfo, error) {
	dir := filepath.Dir(path)
	info, e := os.Lstat(dir)
	if e != nil {
		return nil, ErrDenied
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || st.Uid != uint32(os.Geteuid()) || (info.Mode().Perm() != 0700 && info.Mode().Perm() != 0750) {
		return nil, ErrDenied
	}
	for p := filepath.Dir(dir); ; p = filepath.Dir(p) {
		i, e := os.Lstat(p)
		if e != nil || !i.IsDir() {
			return nil, ErrDenied
		}
		stat, ok := i.Sys().(*syscall.Stat_t)
		if !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
			return nil, ErrDenied
		}
		if i.Mode().Perm()&0022 != 0 && !(stat.Uid == 0 && i.Mode()&os.ModeSticky != 0) {
			return nil, ErrDenied
		}
		if p == "/" {
			break
		}
	}
	return info, nil
}

// Serve owns one explicitly provisioned socket until context cancellation.
// Never removes an existing or stale socket. The supervisor provisions the
// directory and manages restart cleanup; no privileged filesystem changes.
func Serve(ctx context.Context, path string, b *Broker) error {
	return ServeReady(ctx, path, b, nil)
}

// ServeReady signals successful binding and permission setup, exactly once.
func ServeReady(ctx context.Context, path string, b *Broker, ready chan<- struct{}) error {
	if b == nil {
		return ErrDenied
	}
	return serveBound(ctx, path, ready, func(l *net.UnixListener) error { return serve(ctx, l, b) })
}
func serveBound(ctx context.Context, path string, ready chan<- struct{}, run func(*net.UnixListener) error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !socketPath(path) || os.Geteuid() == 0 {
		return ErrDenied
	}
	dir, e := checkDirectory(path)
	if e != nil {
		return e
	}
	if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		return ErrDenied
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		return ErrUnavailable
	}
	l.SetUnlinkOnClose(false)
	defer l.Close()
	created, e := os.Lstat(path)
	if e != nil || created.Mode()&os.ModeSocket == 0 {
		return ErrUnavailable
	}
	defer func() {
		if i, e := os.Lstat(path); e == nil && os.SameFile(i, created) {
			_ = os.Remove(path)
		}
	}()
	mode := os.FileMode(0600)
	if dir.Mode().Perm() == 0750 {
		mode = 0660
		ds := dir.Sys().(*syscall.Stat_t)
		ss, ok := created.Sys().(*syscall.Stat_t)
		if !ok || ds.Gid != ss.Gid {
			return ErrDenied
		}
	}
	if os.Chmod(path, mode) != nil {
		return ErrDenied
	}
	if ready != nil {
		close(ready)
	}
	return run(l)
}

func dialPeer(ctx context.Context, path string, expected Peer) (net.Conn, error) {
	if !socketPath(path) || !expected.valid() {
		return nil, ErrDenied
	}
	i, e := os.Lstat(path)
	if e != nil || i.Mode()&os.ModeSocket == 0 || i.Mode().Perm()&0007 != 0 {
		return nil, ErrDenied
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != expected.UID {
		return nil, ErrDenied
	}
	conn, e := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if e != nil {
		return nil, ErrUnavailable
	}
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return nil, ErrDenied
	}
	peer, e := socketPeer(unix)
	if e != nil || peer != expected {
		conn.Close()
		return nil, ErrDenied
	}
	return conn, nil
}

// ServeDispatch accepts only the exact registered Core peer. Each request
// owns a bounded independent stream; a cancelled request cannot poison others.
func ServeDispatch(ctx context.Context, path string, core Peer, ready chan<- struct{}, handler DispatchHandler) error {
	if !core.valid() || handler == nil {
		return ErrDenied
	}
	return serveBound(ctx, path, ready, func(l *net.UnixListener) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(ctx, func() { _ = l.Close() })
		defer stop()
		slots := make(chan struct{}, MaxConnections)
		var wg sync.WaitGroup
		defer func() { cancel(); wg.Wait() }()
		for {
			conn, e := l.AcceptUnix()
			if e != nil {
				if ctx.Err() != nil {
					return nil
				}
				return ErrUnavailable
			}
			peer, e := socketPeer(conn)
			if e != nil || peer != core {
				_ = conn.Close()
				continue
			}
			select {
			case slots <- struct{}{}:
				wg.Add(1)
				go func() { defer wg.Done(); defer func() { <-slots }(); handleDispatch(ctx, conn, handler) }()
			default:
				_ = conn.Close()
			}
		}
	})
}
