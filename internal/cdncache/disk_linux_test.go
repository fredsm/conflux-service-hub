//go:build linux

package cdncache

import (
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"os"
	"testing"
)

func TestDiskCache(t *testing.T) { exerciseCache(t, connectivity.CacheDisk) }
func TestAnonymousDiskInode(t *testing.T) {
	root := t.TempDir()
	f, err := anonymousFile(root)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.Write([]byte("private")); err != nil {
		t.Fatal(err)
	}
	names, err := os.ReadDir(root)
	if err != nil || len(names) != 0 {
		t.Fatalf("visible cache pathname %v %v", names, err)
	}
}
