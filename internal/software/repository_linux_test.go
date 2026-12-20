//go:build linux

package software

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepositoryPublishRecover(t *testing.T) {
	root := filepath.Join(t.TempDir(), "objects")
	r, e := OpenRepository(root)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	if other, e := OpenRepository(root); e == nil {
		other.Close()
		t.Fatal("double open")
	}
	data := []byte("artifact")
	digest, size, e := ArtifactDigest(bytes.NewReader(data), 100)
	if e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{strings.Repeat("a", 64), strings.Repeat("b", 64)} {
		f, e := r.Stage(id, true)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write(data); e != nil {
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
		if e = r.Promote(context.Background(), id, digest, size); e != nil {
			t.Fatal(e)
		}
	}
	orphan := strings.Repeat("c", 64)
	f, e := r.Stage(orphan, true)
	if e != nil {
		t.Fatal(e)
	}
	f.Close()
	if e = r.Recover(map[string]int64{digest: size}); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(root, stageName(orphan))); !os.IsNotExist(e) {
		t.Fatal(e)
	}
	if e = os.Symlink("/etc/passwd", filepath.Join(root, stageName(orphan))); e != nil {
		t.Fatal(e)
	}
	if e = r.Recover(map[string]int64{digest: size}); e == nil {
		t.Fatal("unsafe entry accepted")
	}
}
