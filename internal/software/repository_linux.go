//go:build linux

package software

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Private repository is never a general storage root. Descriptor-relative
// access and a lifetime flock prevent cross-process publication and cleanup.
type Repository struct{ fd int }

func OpenRepository(root string) (*Repository, error) {
	abs, e := filepath.Abs(root)
	if e != nil {
		return nil, ErrInvalid
	}
	parent, e := unix.Openat2(unix.AT_FDCWD, filepath.Dir(abs), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if e != nil {
		return nil, ErrProvider
	}
	defer unix.Close(parent)
	name := filepath.Base(abs)
	if e = unix.Mkdirat(parent, name, 0700); e != nil && !errors.Is(e, unix.EEXIST) {
		return nil, ErrProvider
	}
	fd, e := unix.Openat2(parent, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, ErrProvider
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil || unix.Fsync(parent) != nil {
		unix.Close(fd)
		return nil, ErrProvider
	}
	return &Repository{fd}, nil
}
func (r *Repository) Close() error { return unix.Close(r.fd) }
func stageName(id string) string   { return "stage-" + id }
func (r *Repository) file(name string, create bool) (*os.File, error) {
	if !ValidDigest(name) && !(strings.HasPrefix(name, "stage-") && ValidDigest(strings.TrimPrefix(name, "stage-"))) {
		return nil, ErrInvalid
	}
	flags := unix.O_RDWR | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if create {
		flags |= unix.O_CREAT | unix.O_EXCL
	}
	fd, e := unix.Openat(r.fd, name, flags, 0600)
	if e != nil {
		return nil, e
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
		unix.Close(fd)
		return nil, ErrInvalid
	}
	if create && unix.Fsync(r.fd) != nil {
		unix.Close(fd)
		return nil, ErrProvider
	}
	return os.NewFile(uintptr(fd), "private-software-artifact"), nil
}
func (r *Repository) Stage(id string, create bool) (*os.File, error) {
	if !ValidDigest(id) {
		return nil, ErrInvalid
	}
	return r.file(stageName(id), create)
}
func (r *Repository) remove(name string) error {
	f, e := r.file(name, false)
	if errors.Is(e, unix.ENOENT) {
		return nil
	}
	if e != nil {
		return e
	}
	f.Close()
	if e = unix.Unlinkat(r.fd, name, 0); e != nil && !errors.Is(e, unix.ENOENT) {
		return e
	}
	return unix.Fsync(r.fd)
}
func (r *Repository) RemoveStage(id string) error {
	if !ValidDigest(id) {
		return ErrInvalid
	}
	return r.remove(stageName(id))
}
func (r *Repository) Reserve(n int64) error {
	var st unix.Statfs_t
	if n < 1 || n > MaxAcquisitionBytes || unix.Fstatfs(r.fd, &st) != nil || st.Bsize <= 0 || st.Blocks > uint64(1<<63-1)/uint64(st.Bsize) || st.Bavail > st.Blocks {
		return ErrLimit
	}
	available := int64(st.Bavail) * int64(st.Bsize)
	total := int64(st.Blocks) * int64(st.Bsize)
	reserve := int64(128 << 20)
	if total/20 > reserve {
		reserve = total / 20
	}
	if available < reserve || n > available-reserve {
		return ErrLimit
	}
	return nil
}

// Promote verifies an existing object on deduplication and never overwrites
// bytes. The directory is synced before a database link can be committed.
func (r *Repository) Promote(ctx context.Context, id, digest string, size int64) error {
	if !ValidDigest(id) || !ValidDigest(digest) || size <= 0 {
		return ErrInvalid
	}
	f, e := r.Stage(id, false)
	if e != nil {
		return e
	}
	st, e := f.Stat()
	if e != nil || st.Size() != size {
		f.Close()
		return ErrInvalid
	}
	e = f.Sync()
	ce := f.Close()
	if e != nil || ce != nil {
		return ErrProvider
	}
	e = unix.Renameat2(r.fd, stageName(id), r.fd, digest, unix.RENAME_NOREPLACE)
	if errors.Is(e, unix.EEXIST) {
		existing, err := r.file(digest, false)
		if err != nil {
			return err
		}
		got, n, err := ArtifactDigest(ContextReader{ctx, existing}, size)
		closeErr := existing.Close()
		if err != nil || closeErr != nil || got != digest || n != size {
			return ErrInvalid
		}
		return r.RemoveStage(id)
	}
	if e != nil {
		return e
	}
	return unix.Fsync(r.fd)
}

// Recover removes only private staged files and unreferenced digest objects.
// Referenced objects must be present with the exact size. Unknown entries or
// insecure files fail closed instead of being deleted.
func (r *Repository) Recover(referenced map[string]int64) error {
	fd, e := unix.Openat(r.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "artifact-directory")
	names, e := f.Readdirnames(8193)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) {
		return e
	}
	if len(names) > 8192 {
		return ErrLimit
	}
	seen := map[string]bool{}
	for _, name := range names {
		obj, e := r.file(name, false)
		if e != nil {
			return e
		}
		st, e := obj.Stat()
		ce := obj.Close()
		if e != nil || ce != nil {
			return ErrProvider
		}
		if size, ok := referenced[name]; ok {
			if !ValidDigest(name) || st.Size() != size {
				return ErrInvalid
			}
			seen[name] = true
			continue
		}
		if e = r.remove(name); e != nil {
			return e
		}
	}
	for digest := range referenced {
		if !seen[digest] {
			return ErrInvalid
		}
	}
	return nil
}

// OpenObject verifies the immutable object's exact bytes before exposing a descriptor.
func (r *Repository) OpenObject(ctx context.Context, digest string, size int64) (*os.File, error) {
	if !ValidDigest(digest) || size < 1 || size > MaxAcquisitionBytes {
		return nil, ErrInvalid
	}
	f, e := r.file(digest, false)
	if e != nil {
		return nil, e
	}
	got, n, e := ArtifactDigest(ContextReader{Context: ctx, Reader: f}, size)
	if e != nil || got != digest || n != size {
		f.Close()
		return nil, ErrInvalid
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func (r *Repository) RemoveObject(digest string) error {
	if !ValidDigest(digest) {
		return ErrInvalid
	}
	return r.remove(digest)
}
