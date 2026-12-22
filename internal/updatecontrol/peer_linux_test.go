//go:build linux

package updatecontrol

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestDialTrustedUnix(t *testing.T) {
	// Keep the pathname short enough for Linux sockaddr_un.
	dir, e := os.MkdirTemp("", "cfx-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "control.sock")
	listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	uid := uint32(os.Geteuid())
	conn, e := dialTrustedUnix(context.Background(), p, uid)
	if e != nil {
		t.Fatal(e)
	}
	conn.Close()
	if conn, e = dialTrustedUnix(context.Background(), p, uid^1); e == nil {
		conn.Close()
		t.Fatal("accepted wrong peer UID")
	}
}
