//go:build linux

package software

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
)

// Walk from / using descriptors: every ancestor is root-owned and cannot
// be group/other writable. No symbolic links or arbitrary configured paths.
func trustedInstallDir(path string) (int, error) {
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, ErrProvider
	}
	for _, name := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			unix.Close(fd)
			return -1, ErrInvalid
		}
		next, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return -1, ErrProvider
		}
		fd = next
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		unix.Close(fd)
		return -1, ErrInvalid
	}
	return fd, nil
}
func LoadInstallTargets() ([]InstallTarget, error) {
	fd, e := trustedInstallDir(TargetConfigDir)
	if e != nil {
		return nil, e
	}
	defer unix.Close(fd)
	dup, e := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrProvider
	}
	dir := os.NewFile(uintptr(dup), "targets")
	names, e := dir.Readdirnames(MaxTargets + 1)
	dir.Close()
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, ErrProvider
	}
	if len(names) > MaxTargets {
		return nil, ErrLimit
	}
	sort.Strings(names)
	out := []InstallTarget{}
	for _, name := range names {
		if !targetFilename(name) {
			return nil, ErrInvalid
		}
		config, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if e != nil {
			return nil, ErrProvider
		}
		var st unix.Stat_t
		if unix.Fstat(config, &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Nlink != 1 || st.Size < 1 || st.Size > 64<<10 {
			unix.Close(config)
			return nil, ErrInvalid
		}
		file := os.NewFile(uintptr(config), "target")
		var t InstallTarget
		e = ReadInstallJSON(file, &t)
		file.Close()
		if e != nil || t.ID+".json" != name {
			return nil, ErrInvalid
		}
		out = append(out, t)
	}
	return out, ValidateTargets(out)
}
func CheckDeploymentHost() ([]InstallTarget, error) {
	targets, e := LoadInstallTargets()
	if e != nil {
		return nil, e
	}
	uid := uint32(os.Geteuid())
	if uid == 0 {
		return nil, ErrInvalid
	}
	for _, t := range targets {
		if t.InstallerUID == uid || t.AppUID == uid {
			return nil, ErrInvalid
		}
	}
	return targets, nil
}

// InstallAgent is an offline, one-shot adapter. It does not use Core's
// database, repository, secrets, sockets, service manager or updater.
func InstallAgent(ctx context.Context, id string, p InstallPlan, body io.Reader) (InstallResult, error) {
	targets, e := LoadInstallTargets()
	if e != nil {
		return InstallResult{}, e
	}
	target, e := FindInstallTarget(targets, id)
	if e != nil {
		return InstallResult{}, e
	}
	if e = p.CheckTarget(target); e != nil {
		return InstallResult{}, e
	}
	if uint32(os.Geteuid()) != target.InstallerUID || os.Getuid() != os.Geteuid() || os.Getegid() == 0 || runtime.GOARCH != target.Platform.Arch {
		return InstallResult{}, ErrInvalid
	}
	var capHeader unix.CapUserHeader
	capHeader.Version = unix.LINUX_CAPABILITY_VERSION_3
	var capData [2]unix.CapUserData
	if unix.Capget(&capHeader, &capData[0]) != nil {
		return InstallResult{}, ErrInvalid
	}
	for _, c := range capData {
		if c.Effective != 0 || c.Permitted != 0 || c.Inheritable != 0 {
			return InstallResult{}, ErrInvalid
		}
	}
	groups, e := os.Getgroups()
	if e != nil {
		return InstallResult{}, ErrInvalid
	}
	for _, g := range groups {
		if g == 0 {
			return InstallResult{}, ErrInvalid
		}
	}
	parent, e := trustedInstallDir(InstallRoot)
	if e != nil {
		return InstallResult{}, e
	}
	defer unix.Close(parent)
	fd, e := unix.Openat(parent, id, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return InstallResult{}, ErrProvider
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != target.InstallerUID || st.Mode&07777 != 0755 {
		return InstallResult{}, ErrInvalid
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return InstallResult{}, ErrBusy
	}
	return installInto(ctx, fd, target, p, body, func() error {
		current, e := LoadInstallTargets()
		if e != nil {
			return e
		}
		latest, e := FindInstallTarget(current, id)
		if e != nil || latest.Fingerprint() != target.Fingerprint() {
			return ErrInvalid
		}
		return nil
	})
}
func openInstalled(fd int, name string, uid uint32) (*os.File, error) {
	n, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	var st unix.Stat_t
	if unix.Fstat(n, &st) != nil || st.Uid != uid || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0555 || st.Nlink != 1 {
		unix.Close(n)
		return nil, ErrInvalid
	}
	return os.NewFile(uintptr(n), "installed"), nil
}
func installInto(ctx context.Context, fd int, t InstallTarget, p InstallPlan, body io.Reader, guard func() error) (InstallResult, error) {
	out := InstallResult{TargetID: t.ID, Digest: p.Digest, Size: p.Size}
	if e := p.CheckTarget(t); e != nil {
		return InstallResult{}, e
	}
	if guard == nil {
		return InstallResult{}, ErrInvalid
	}
	if e := guard(); e != nil {
		return InstallResult{}, e
	}
	name := "binary-" + p.Digest
	existing, e := openInstalled(fd, name, t.InstallerUID)
	if e == nil {
		defer existing.Close()
		got, n, e := ArtifactDigest(ContextReader{Context: ctx, Reader: existing}, p.Size)
		if e != nil || got != p.Digest || n != p.Size || ValidateExecutable(existing, n, p.Platform) != nil {
			return InstallResult{}, ErrInvalid
		}
		if e = unix.Fsync(fd); e != nil {
			return InstallResult{}, ErrProvider
		}
		out.Status = "already-staged"
		return out, nil
	}
	if !errors.Is(e, unix.ENOENT) {
		return InstallResult{}, ErrInvalid
	}
	dup, e := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return InstallResult{}, ErrProvider
	}
	dir := os.NewFile(uintptr(dup), "versions")
	names, e := dir.Readdirnames(17)
	dir.Close()
	if e != nil && !errors.Is(e, io.EOF) {
		return InstallResult{}, ErrProvider
	}
	if len(names) >= 16 {
		return InstallResult{}, ErrLimit
	}
	var total int64
	for _, entry := range names {
		if !strings.HasPrefix(entry, "binary-") || !ValidDigest(strings.TrimPrefix(entry, "binary-")) {
			return InstallResult{}, ErrInvalid
		}
		f, e := openInstalled(fd, entry, t.InstallerUID)
		if e != nil {
			return InstallResult{}, ErrInvalid
		}
		st, e := f.Stat()
		f.Close()
		if e != nil || st.Size() < 1 || st.Size() > MaxAcquisitionBytes {
			return InstallResult{}, ErrInvalid
		}
		total += st.Size()
	}
	if total > 4<<30-p.Size {
		return InstallResult{}, ErrLimit
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || fs.Bsize <= 0 || fs.Bavail > uint64(1<<63-1)/uint64(fs.Bsize) || int64(fs.Bavail)*int64(fs.Bsize) < p.Size+128<<20 {
		return InstallResult{}, ErrLimit
	}
	random := make([]byte, 16)
	if _, e = rand.Read(random); e != nil {
		return InstallResult{}, ErrProvider
	}
	stage := "stage-" + hex.EncodeToString(random)
	nfd, e := unix.Openat(fd, stage, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return InstallResult{}, ErrProvider
	}
	file := os.NewFile(uintptr(nfd), "staged")
	defer file.Close()
	defer func() { _ = unix.Unlinkat(fd, stage, 0); _ = unix.Fsync(fd) }()
	n, e := io.Copy(file, io.LimitReader(ContextReader{Context: ctx, Reader: body}, p.Size+1))
	if e != nil || n != p.Size {
		return InstallResult{}, ErrInvalid
	}
	if _, e = file.Seek(0, io.SeekStart); e != nil {
		return InstallResult{}, ErrProvider
	}
	got, n, e := ArtifactDigest(ContextReader{Context: ctx, Reader: file}, p.Size)
	if e != nil || got != p.Digest || n != p.Size || ValidateExecutable(file, n, p.Platform) != nil {
		return InstallResult{}, ErrInvalid
	}
	// Re-read root provisioning immediately before publication.
	if e = guard(); e != nil {
		return InstallResult{}, e
	}
	if ctx.Err() != nil {
		return InstallResult{}, ctx.Err()
	}
	if e = file.Chmod(0555); e != nil {
		return InstallResult{}, ErrProvider
	}
	if e = file.Sync(); e != nil {
		return InstallResult{}, ErrProvider
	}
	if e = unix.Renameat2(fd, stage, fd, name, unix.RENAME_NOREPLACE); e != nil {
		return InstallResult{}, ErrProvider
	}
	if e = unix.Fsync(fd); e != nil {
		return InstallResult{}, ErrProvider
	}
	out.Status = "staged"
	return out, nil
}
