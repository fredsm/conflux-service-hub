package updater

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestVerifyOpenDatabase(t *testing.T) {
	dir := t.TempDir()
	file, err := os.Create(filepath.Join(dir, "active.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	fdDir := filepath.Join("/proc", strconv.Itoa(os.Getpid()), "fd")
	if err := verifyOpenDatabase(file.Name(), fdDir); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other.db")
	if err := os.WriteFile(other, []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyOpenDatabase(other, fdDir); err == nil {
		t.Fatal("wrong database accepted")
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := verifyOpenDatabase(file.Name(), fdDir); err == nil {
		t.Fatal("closed database accepted")
	}
}
