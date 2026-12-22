package vault

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

type Keyring struct{ dir string }

func NewKeyring(dir string) *Keyring { return &Keyring{dir: dir} }
func DefaultKeyDir(db string) string { return db + ".vault-keys" }
func (k *Keyring) checkDir(create bool) error {
	if k == nil || k.dir == "" {
		return ErrKey
	}
	abs, e := filepath.Abs(k.dir)
	if e != nil {
		return ErrKey
	}
	parent := filepath.Dir(abs)
	resolved, e := filepath.EvalSymlinks(parent)
	if e != nil || resolved != parent {
		return ErrKey
	}
	if create {
		if e := os.Mkdir(k.dir, 0700); e != nil && !os.IsExist(e) {
			return ErrKey
		}
		parent, e := os.Open(filepath.Dir(k.dir))
		if e != nil {
			return ErrKey
		}
		e = parent.Sync()
		parent.Close()
		if e != nil {
			return ErrKey
		}
	}
	info, e := os.Lstat(k.dir)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return ErrKey
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return ErrKey
	}
	return nil
}
func (k *Keyring) path(version int64) string {
	return filepath.Join(k.dir, fmt.Sprintf("key-%010d", version))
}
func (k *Keyring) read(version int64) ([]byte, error) {
	if version < 1 || k.checkDir(false) != nil {
		return nil, ErrKey
	}
	// Pin the key directory, then open the exact child without following links.
	dir, e := unix.Open(k.dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrKey
	}
	defer unix.Close(dir)
	var ds unix.Stat_t
	if unix.Fstat(dir, &ds) != nil || ds.Uid != uint32(os.Geteuid()) || ds.Mode&0777 != 0700 {
		return nil, ErrKey
	}
	fd, e := unix.Openat(dir, filepath.Base(k.path(version)), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrKey
	}
	f := os.NewFile(uintptr(fd), "vault-key")
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != 32 {
		return nil, ErrKey
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return nil, ErrKey
	}
	b, e := io.ReadAll(io.LimitReader(f, 33))
	if e != nil || len(b) != 32 {
		clear(b)
		return nil, ErrKey
	}
	return b, nil
}
func (k *Keyring) Load(version int64, fingerprint []byte) ([]byte, error) {
	b, e := k.read(version)
	if e != nil {
		return nil, e
	}
	if len(fingerprint) != 32 || subtle.ConstantTimeCompare(Fingerprint(b), fingerprint) != 1 {
		clear(b)
		return nil, ErrKey
	}
	return b, nil
}

// Provision is called only for an unregistered next version in a database
// transaction. Atomic no-overwrite publication makes a crash orphan reusable;
// registered keys must always use Load, never Provision.
func (k *Keyring) Provision(version int64) ([]byte, error) {
	if version < 1 || k.checkDir(true) != nil {
		return nil, ErrKey
	}
	if _, e := os.Lstat(k.path(version)); e == nil {
		dir, e := os.Open(k.dir)
		if e != nil {
			return nil, ErrKey
		}
		e = dir.Sync()
		dir.Close()
		if e != nil {
			return nil, ErrKey
		}
		return k.read(version)
	} else if !os.IsNotExist(e) {
		return nil, ErrKey
	}
	b := make([]byte, 32)
	defer clear(b)
	if _, e := rand.Read(b); e != nil {
		return nil, e
	}
	f, e := os.CreateTemp(k.dir, ".key-")
	if e != nil {
		return nil, ErrKey
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return nil, ErrKey
	}
	if e = os.Link(f.Name(), k.path(version)); e != nil && !os.IsExist(e) {
		return nil, ErrKey
	}
	dir, e := os.Open(k.dir)
	if e != nil {
		return nil, ErrKey
	}
	e = dir.Sync()
	dir.Close()
	if e != nil {
		return nil, ErrKey
	}
	return k.read(version)
}
