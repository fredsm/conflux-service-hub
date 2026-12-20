//go:build linux

package software

import (
	"bytes"
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestInactiveInstallAtomic(t *testing.T) {
	if os.Geteuid() < 100 {
		t.Skip("requires non-root test user")
	}
	dir := t.TempDir()
	fd, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	target, p, data := testInstallPlan(t)
	target.InstallerUID = uint32(os.Geteuid())
	target.AppUID = target.InstallerUID + 1
	p.TargetFingerprint = target.Fingerprint()
	ctx := context.Background()
	guard := func() error { return nil }
	bad := append([]byte(nil), data...)
	bad[len(bad)-1] = 1
	if _, e = installInto(ctx, fd, target, p, bytes.NewReader(bad), guard); e == nil {
		t.Fatal("tampered bytes staged")
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 0 {
		t.Fatal(entries, e)
	}
	checks := 0
	if _, e = installInto(ctx, fd, target, p, bytes.NewReader(data), func() error {
		checks++
		if checks > 1 {
			return errors.New("revoked")
		}
		return nil
	}); e == nil {
		t.Fatal("revoked target installed")
	}
	out, e := installInto(ctx, fd, target, p, bytes.NewReader(data), guard)
	if e != nil || out.Status != "staged" {
		t.Fatal(out, e)
	}
	st, e := os.Stat(filepath.Join(dir, "binary-"+p.Digest))
	if e != nil || st.Mode().Perm() != 0555 {
		t.Fatal(st, e)
	}
	out, e = installInto(ctx, fd, target, p, bytes.NewReader(data), guard)
	if e != nil || out.Status != "already-staged" {
		t.Fatal(out, e)
	}
	entries, e = os.ReadDir(dir)
	if e != nil || len(entries) != 1 {
		t.Fatal(entries, e)
	}
}
