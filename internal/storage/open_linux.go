//go:build linux

package storage

import (
	"errors"
	"fmt"
	"os"
	"path"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"golang.org/x/sys/unix"
)

type fileObject struct {
	file     *os.File
	metadata Metadata
}

func (f *fileObject) Metadata() Metadata                        { return f.metadata }
func (f *fileObject) Read(p []byte) (int, error)                { return f.file.Read(p) }
func (f *fileObject) ReadAt(p []byte, off int64) (int, error)   { return f.file.ReadAt(p, off) }
func (f *fileObject) Seek(off int64, whence int) (int64, error) { return f.file.Seek(off, whence) }
func (f *fileObject) Close() error                              { return f.file.Close() }

func openRoot(name string) (int, error) {
	// No symlink or magic-link anywhere in the configured absolute path.
	// Crossing into the explicitly approved root's mount is permitted.
	return unix.Openat2(unix.AT_FDCWD, name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
}

func openObject(def connectivity.Storage, name string) (Object, error) {
	root, err := openRoot(def.Root)
	if err != nil {
		return nil, rootError(err)
	}
	defer unix.Close(root)
	if def.Mode() == connectivity.StorageMounted {
		// A mounted resource must name the mount itself, not its parent or a
		// subdirectory. Check mount identity, including same-device bind mounts.
		parent, err := openRoot(path.Dir(def.Root))
		if err != nil {
			return nil, rootError(err)
		}
		defer unix.Close(parent)
		var a, b unix.Statx_t
		if unix.Statx(root, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &a) != nil ||
			unix.Statx(parent, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &b) != nil ||
			a.Mask&unix.STATX_MNT_ID == 0 || b.Mask&unix.STATX_MNT_ID == 0 || a.Mnt_id == b.Mnt_id {
			return nil, ErrUnavailable
		}
	}
	// Resolve in one kernel operation, so concurrent rename/symlink swaps
	// cannot escape the root. Do not cross nested mounts or bind mounts.
	// O_PATH avoids opening a device/FIFO for IO before verifying its type.
	fd, err := unix.Openat2(root, name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, objectError(err)
	}
	defer unix.Close(fd)
	var before unix.Stat_t
	if unix.Fstat(fd, &before) != nil {
		return nil, ErrUnavailable
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 {
		return nil, ErrDenied
	}
	// Reopen only the already verified pinned inode through our own proc fd.
	// Never reopen the caller's pathname. Proc must be available; fail closed
	// otherwise. No device or FIFO can be opened via the user-controlled name.
	readFD, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", fd), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrUnavailable
	}
	var after unix.Stat_t
	if unix.Fstat(readFD, &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino ||
		after.Mode&unix.S_IFMT != unix.S_IFREG || after.Nlink != 1 || after.Size < 0 {
		unix.Close(readFD)
		return nil, ErrDenied
	}
	file := os.NewFile(uintptr(readFD), "storage-object")
	if file == nil {
		unix.Close(readFD)
		return nil, ErrUnavailable
	}
	return &fileObject{file: file, metadata: Metadata{Size: after.Size, Modified: time.Unix(after.Mtim.Sec, after.Mtim.Nsec).UTC()}}, nil
}

func rootError(err error) error {
	switch {
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EINVAL):
		return ErrUnsupported
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		return ErrDenied
	default:
		return ErrUnavailable
	}
}

func objectError(err error) error {
	switch {
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
		return ErrNotFound
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EINVAL):
		return ErrUnsupported
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.EXDEV), errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		return ErrDenied
	default:
		return ErrUnavailable
	}
}

