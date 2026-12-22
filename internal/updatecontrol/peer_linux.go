//go:build linux

package updatecontrol

import (
	"context"
	"net"
	"syscall"
	"time"
)

// Verify the server's kernel-authenticated UID, not its pathname or HTTP
// response. Production requires root inside the native host/LXC namespace.
func dialTrustedUnix(ctx context.Context, path string, uid uint32) (net.Conn, error) {
	conn, e := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", path)
	if e != nil {
		return nil, ErrUnavailable
	}
	u, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return nil, ErrUnavailable
	}
	raw, e := u.SyscallConn()
	if e != nil {
		conn.Close()
		return nil, ErrUnavailable
	}
	var cred *syscall.Ucred
	var inner error
	e = raw.Control(func(fd uintptr) {
		cred, inner = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if e != nil || inner != nil || cred == nil || cred.Uid != uid {
		conn.Close()
		return nil, ErrUnavailable
	}
	return conn, nil
}
