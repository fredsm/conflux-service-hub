//go:build linux

package software

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type hostLifecycle struct {
	fd     int
	target InstallTarget
	root   string
}

func readRootFile(fd int, name string, max int64) ([]byte, error) {
	n, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(n), "root-metadata")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(n, &st) != nil || st.Uid != 0 || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Size < 1 || st.Size > max {
		return nil, ErrInvalid
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) != st.Size {
		return nil, ErrInvalid
	}
	return b, nil
}
func lifecycleKey(t InstallTarget) (ed25519.PrivateKey, error) {
	fd, e := trustedInstallDir(LifecycleKeyDir)
	if e != nil {
		return nil, e
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&07777 != 0700 {
		return nil, ErrInvalid
	}
	raw, e := readRootFile(fd, t.ID+".key", 256)
	if e != nil {
		return nil, e
	}
	defer clear(raw)
	seed, e := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(raw)))
	if e != nil || len(seed) != ed25519.SeedSize {
		return nil, ErrInvalid
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	if base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) != t.Lifecycle.ReceiptKey {
		clear(key)
		return nil, ErrInvalid
	}
	return key, nil
}
func RunHostLifecycle(ctx context.Context, id string, req LifecycleRequest) (LifecycleReceipt, error) {
	return runHostLifecycle(ctx, id, req, false, nil)
}
func runHostLifecycle(ctx context.Context, id string, req LifecycleRequest, recoverOnly bool, admit func(context.Context) error) (LifecycleReceipt, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || !ValidID(id) || req.Plan.TargetID != id {
		return LifecycleReceipt{}, ErrInvalid
	}
	targets, e := LoadInstallTargets()
	if e != nil {
		return LifecycleReceipt{}, e
	}
	t, e := FindInstallTarget(targets, id)
	if e != nil || req.CheckTarget(t) != nil || t.Platform.Arch != runtime.GOARCH {
		return LifecycleReceipt{}, ErrInvalid
	}
	key, e := lifecycleKey(t)
	if e != nil {
		return LifecycleReceipt{}, e
	}
	defer clear(key)
	parent, e := trustedInstallDir(ActiveRoot)
	if e != nil {
		return LifecycleReceipt{}, e
	}
	defer unix.Close(parent)
	fd, e := unix.Openat(parent, id, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return LifecycleReceipt{}, ErrProvider
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&07777 != 0755 {
		return LifecycleReceipt{}, ErrInvalid
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return LifecycleReceipt{}, ErrBusy
	}
	b := &hostLifecycle{fd: fd, target: t, root: filepath.Join(ActiveRoot, id)}
	if e = b.validateUnit(ctx); e != nil {
		return LifecycleReceipt{}, e
	}
	var j LifecycleJournal
	raw, e := readRootFile(fd, "journal.json", 256<<10)
	if e == nil {
		if json.Unmarshal(raw, &j) != nil || j.Sequence == 0 || j.Active != nil && !j.Active.Valid() || j.Pending != nil && !j.Pending.Valid() {
			return LifecycleReceipt{}, ErrInvalid
		}
	} else if !errors.Is(e, unix.ENOENT) {
		return LifecycleReceipt{}, e
	}
	if j.Pending == nil {
		if e = b.checkSelection(j.Active); e != nil {
			return LifecycleReceipt{}, e
		}
	}
	return runLifecycleAdmitted(ctx, b, j, req, t, key, recoverOnly, admit)
}
func (b *hostLifecycle) Guard() error {
	ts, e := LoadInstallTargets()
	if e != nil {
		return e
	}
	t, e := FindInstallTarget(ts, b.target.ID)
	if e != nil || t.Fingerprint() != b.target.Fingerprint() {
		return ErrInvalid
	}
	return nil
}
func randomName(prefix string) (string, error) {
	raw := make([]byte, 16)
	if _, e := rand.Read(raw); e != nil {
		return "", e
	}
	return prefix + hex.EncodeToString(raw), nil
}
func (b *hostLifecycle) Save(j LifecycleJournal) error {
	raw, e := json.Marshal(j)
	if e != nil || len(raw) > 256<<10 {
		return ErrInvalid
	}
	name, e := randomName("journal-")
	if e != nil {
		return e
	}
	n, e := unix.Openat(b.fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(n), "journal")
	defer f.Close()
	defer unix.Unlinkat(b.fd, name, 0)
	if _, e = f.Write(raw); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = unix.Renameat(b.fd, name, b.fd, "journal.json"); e != nil {
		return e
	}
	return unix.Fsync(b.fd)
}
func verifiedFile(ctx context.Context, f *os.File, p InstallPlan) error {
	got, n, e := ArtifactDigest(ContextReader{Context: ctx, Reader: f}, p.Size)
	if e != nil || n != p.Size || got != p.Digest || ValidateExecutable(f, n, p.Platform) != nil {
		return ErrInvalid
	}
	return nil
}
func (b *hostLifecycle) Prepare(ctx context.Context, p InstallPlan) error {
	if p.CheckHistoricalTarget(b.target) != nil {
		return ErrInvalid
	}
	name := "binary-" + p.Digest
	existing, e := openInstalled(b.fd, name, 0)
	if e == nil {
		defer existing.Close()
		return verifiedFile(ctx, existing, p)
	}
	if !errors.Is(e, unix.ENOENT) {
		return ErrInvalid
	}
	// Root never runs installer-owned content. Copy to an independently verified,
	// root-owned slot before switching the fixed, root-managed service.
	parent, e := trustedInstallDir(InstallRoot)
	if e != nil {
		return e
	}
	defer unix.Close(parent)
	src, e := unix.Openat(parent, b.target.ID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(src)
	var st unix.Stat_t
	if unix.Fstat(src, &st) != nil || st.Uid != b.target.InstallerUID || st.Mode&07777 != 0755 {
		return ErrInvalid
	}
	f, e := openInstalled(src, name, b.target.InstallerUID)
	if e != nil {
		return e
	}
	defer f.Close()
	dup, e := unix.Openat(b.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	dir := os.NewFile(uintptr(dup), "active-dir")
	names, e := dir.Readdirnames(65)
	dir.Close()
	if e != nil && !errors.Is(e, io.EOF) {
		return e
	}
	if len(names) >= 64 {
		return ErrLimit
	}
	count := 0
	var total int64
	for _, n := range names {
		if strings.HasPrefix(n, "binary-") {
			if !ValidDigest(strings.TrimPrefix(n, "binary-")) {
				return ErrInvalid
			}
			v, e := openInstalled(b.fd, n, 0)
			if e != nil {
				return e
			}
			info, e := v.Stat()
			v.Close()
			if e != nil || info.Size() < 1 || info.Size() > MaxAcquisitionBytes {
				return ErrInvalid
			}
			count++
			total += info.Size()
		}
	}
	if count >= 16 || total > 4<<30-p.Size {
		return ErrLimit
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(b.fd, &fs) != nil || fs.Bsize <= 0 || fs.Bavail > uint64(1<<63-1)/uint64(fs.Bsize) || int64(fs.Bavail)*int64(fs.Bsize) < p.Size+(128<<20) {
		return ErrLimit
	}
	stage, e := randomName("copy-")
	if e != nil {
		return e
	}
	n, e := unix.Openat(b.fd, stage, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	out := os.NewFile(uintptr(n), "root-copy")
	defer out.Close()
	defer unix.Unlinkat(b.fd, stage, 0)
	size, e := io.Copy(out, io.LimitReader(ContextReader{Context: ctx, Reader: f}, p.Size+1))
	if e != nil || size != p.Size {
		return ErrInvalid
	}
	if _, e = out.Seek(0, io.SeekStart); e != nil {
		return e
	}
	if e = verifiedFile(ctx, out, p); e != nil {
		return e
	}
	if e = out.Chmod(0555); e != nil {
		return e
	}
	if e = out.Sync(); e != nil {
		return e
	}
	if e = unix.Renameat2(b.fd, stage, b.fd, name, unix.RENAME_NOREPLACE); e != nil {
		return e
	}
	return unix.Fsync(b.fd)
}
func (b *hostLifecycle) checkSelection(p *InstallPlan) error {
	buf := make([]byte, 128)
	n, e := unix.Readlinkat(b.fd, "current", buf)
	if p == nil && errors.Is(e, unix.ENOENT) {
		return nil
	}
	if e != nil || p == nil || string(buf[:n]) != "binary-"+p.Digest {
		return ErrInvalid
	}
	return nil
}
func (b *hostLifecycle) Select(p *InstallPlan) error {
	var st unix.Stat_t
	e := unix.Fstatat(b.fd, "current", &st, unix.AT_SYMLINK_NOFOLLOW)
	if e == nil && st.Mode&unix.S_IFMT != unix.S_IFLNK {
		return ErrInvalid
	}
	if e != nil && !errors.Is(e, unix.ENOENT) {
		return e
	}
	if p == nil {
		if e == nil {
			if e = unix.Unlinkat(b.fd, "current", 0); e != nil {
				return e
			}
		}
		return unix.Fsync(b.fd)
	}
	name, e := randomName("select-")
	if e != nil {
		return e
	}
	if e = unix.Symlinkat("binary-"+p.Digest, b.fd, name); e != nil {
		return e
	}
	defer unix.Unlinkat(b.fd, name, 0)
	if e = unix.Renameat(b.fd, name, b.fd, "current"); e != nil {
		return e
	}
	return unix.Fsync(b.fd)
}
func (b *hostLifecycle) unit() string { return "conflux-app-" + b.target.ID + ".service" }
func (b *hostLifecycle) systemctl(ctx context.Context, args ...string) (string, error) {
	call, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(call, "/usr/bin/systemctl", append(append([]string{"--no-pager", "--no-ask-password"}, args...), b.unit())...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "SYSTEMD_PAGER=cat"}
	w := &limitedOutput{limit: 32 << 10}
	cmd.Stdout = w
	cmd.Stderr = io.Discard
	if e := cmd.Run(); e != nil {
		return "", ErrProvider
	}
	return string(w.data), nil
}

type limitedOutput struct {
	data  []byte
	limit int
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > w.limit-len(w.data) {
		return 0, ErrLimit
	}
	w.data = append(w.data, p...)
	return len(p), nil
}
func (b *hostLifecycle) properties(ctx context.Context) (map[string]string, error) {
	out, e := b.systemctl(ctx, "show", "--property=LoadState,User,Type,NoNewPrivileges,ExecStart,ActiveState,SubState,MainPID,DynamicUser")
	if e != nil {
		return nil, e
	}
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			m[k] = v
		}
	}
	return m, nil
}
func (b *hostLifecycle) validateUnit(ctx context.Context) error {
	m, e := b.properties(ctx)
	if e != nil {
		return e
	}
	// Host owns the entire unit. Enforce the essential identity and exact fixed
	// executable path; no commands or unit names originate from management.
	if m["LoadState"] != "loaded" || m["User"] != strconv.FormatUint(uint64(b.target.AppUID), 10) || m["DynamicUser"] != "no" || m["NoNewPrivileges"] != "yes" || (m["Type"] != "simple" && m["Type"] != "exec") || !strings.HasPrefix(m["ExecStart"], "{ path="+filepath.Join(b.root, "current")+" ;") {
		return ErrInvalid
	}
	return nil
}
func (b *hostLifecycle) Stop(ctx context.Context) error {
	if e := b.validateUnit(ctx); e != nil {
		return e
	}
	if _, e := b.systemctl(ctx, "stop"); e != nil {
		return e
	}
	m, e := b.properties(ctx)
	if e != nil || m["MainPID"] != "0" || (m["ActiveState"] != "inactive" && m["ActiveState"] != "failed") {
		return ErrProvider
	}
	return nil
}
func processUID(pid uint64, uid uint32) bool {
	f, e := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if e != nil {
		return false
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 64<<10))
	if e != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(fields) != 4 {
				return false
			}
			expected := strconv.FormatUint(uint64(uid), 10)
			for _, v := range fields {
				if v != expected {
					return false
				}
			}
			return true
		}
	}
	return false
}
func (b *hostLifecycle) StartHealthy(ctx context.Context, p InstallPlan) error {
	if e := b.validateUnit(ctx); e != nil {
		return e
	}
	if e := b.checkSelection(&p); e != nil {
		return e
	}
	if _, e := b.systemctl(ctx, "start"); e != nil {
		return e
	}
	health, cancel := context.WithTimeout(ctx, time.Duration(b.target.Lifecycle.HealthSeconds)*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	consecutive := 0
	for {
		if health.Err() != nil {
			return ErrProvider
		}
		m, e := b.properties(health)
		ok := e == nil && m["ActiveState"] == "active" && m["SubState"] == "running"
		pid, pe := strconv.ParseUint(m["MainPID"], 10, 32)
		if pe != nil || pid == 0 {
			ok = false
		}
		if ok {
			expected, e := os.Stat(filepath.Join(b.root, "binary-"+p.Digest))
			actual, ae := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
			ok = e == nil && ae == nil && os.SameFile(expected, actual) && processUID(pid, b.target.AppUID)
		}
		if ok && b.target.Lifecycle.HealthPort != 0 {
			r, e := http.NewRequestWithContext(health, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/healthz", b.target.Lifecycle.HealthPort), nil)
			if e != nil {
				return e
			}
			resp, e := client.Do(r)
			ok = e == nil
			if resp != nil {
				ok = ok && resp.StatusCode >= 200 && resp.StatusCode < 300
				resp.Body.Close()
			}
		}
		if ok {
			consecutive++
			if consecutive >= 3 {
				return nil
			}
		} else {
			consecutive = 0
		}
		select {
		case <-health.Done():
			return ErrProvider
		case <-time.After(time.Second):
		}
	}
}
