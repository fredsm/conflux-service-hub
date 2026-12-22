package vault

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeyringRejectsSymlinkedParentAndKey(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if e := os.Mkdir(real, 0700); e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(real, "keys")
	k := NewKeyring(dir)
	b, e := k.Provision(1)
	if e != nil {
		t.Fatal(e)
	}
	fp := Fingerprint(b)
	clear(b)
	alias := filepath.Join(root, "alias")
	if e = os.Symlink(real, alias); e != nil {
		t.Fatal(e)
	}
	linked := NewKeyring(filepath.Join(alias, "keys"))
	if _, e = linked.Load(1, fp); e == nil {
		t.Fatal("followed symlinked ancestor")
	}
	if _, e = linked.Provision(2); e == nil {
		t.Fatal("provisioned via symlinked ancestor")
	}
	if _, e = os.Stat(filepath.Join(dir, "key-0000000002")); !os.IsNotExist(e) {
		t.Fatal("unexpected new key")
	}
	path := k.path(1)
	moved := filepath.Join(real, "saved")
	if e = os.Rename(path, moved); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(moved, path); e != nil {
		t.Fatal(e)
	}
	if _, e = k.Load(1, fp); e == nil {
		t.Fatal("followed key symlink")
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(moved, path); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = k.Load(1, fp); e == nil {
		t.Fatal("accepted exposed key")
	}
	if e = os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	b, e = k.Load(1, fp)
	if e != nil {
		t.Fatal(e)
	}
	clear(b)
}
