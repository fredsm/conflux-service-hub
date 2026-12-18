//go:build linux

package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"golang.org/x/sys/unix"
)

func TestSecureOpenAndLargeOffsets(t *testing.T) {
	dir := t.TempDir()
	root, err := New(connectivity.Storage{Root: dir}, []string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "maps.pmtiles")
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	const offset = int64(5) << 30
	if _, err = f.WriteAt([]byte("tile"), offset); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	obj, err := root.Open(context.Background(), "maps.pmtiles")
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Close()
	if obj.Metadata().Size != offset+4 {
		t.Fatal("incorrect size")
	}
	b := make([]byte, 4)
	if _, err = obj.ReadAt(b, offset); err != nil || string(b) != "tile" {
		t.Fatalf("large offset: %q %v", b, err)
	}
	// The original descriptor is stable across path replacement.
	if err = os.Rename(name, filepath.Join(dir, "old")); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(name, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = obj.ReadAt(b, offset); err != nil || string(b) != "tile" {
		t.Fatal("descriptor changed after rename")
	}
}

func TestSecureOpenRejectsUnsafeObjects(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("hidden"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{secret, "link"}, {outside, "directory-link"}} {
		if err := os.Symlink(pair[0], filepath.Join(dir, pair[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Mkfifo(filepath.Join(dir, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(secret, filepath.Join(dir, "hardlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "directory"), 0700); err != nil {
		t.Fatal(err)
	}
	r, err := New(connectivity.Storage{Root: dir}, []string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"link", "directory-link/secret", "fifo", "hardlink", "directory", "../secret"} {
		if f, err := r.Open(context.Background(), name); err == nil {
			f.Close()
			t.Fatalf("opened %s", name)
		}
	}
	if f, err := r.Open(context.Background(), "missing"); !errors.Is(err, ErrNotFound) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("missing: %v", err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err = os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	r, err = New(connectivity.Storage{Root: alias}, []string{alias}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if f, err := r.Open(context.Background(), "hardlink"); err == nil {
		f.Close()
		t.Fatal("symlink root accepted")
	}
	if err = os.WriteFile(filepath.Join(dir, "fallback"), []byte("not mounted"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err = New(connectivity.Storage{Root: dir, Backend: connectivity.StorageMounted}, []string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if f, err := r.Open(context.Background(), "fallback"); !errors.Is(err, ErrUnavailable) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("missing mount accepted: %v", err)
	}
}
