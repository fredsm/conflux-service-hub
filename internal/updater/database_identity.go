package updater

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// VerifyDatabase checks the running service's open file identity before any
// destructive update step. It works for legacy binaries and explicit CLI
// overrides without trusting an environment file or a public health response.
func (s Systemd) VerifyDatabase(ctx context.Context, database string) error {
	pid, err := systemctl(ctx, "show", "--property=MainPID", "--value", "conflux.service")
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(pid)
	if err != nil || n <= 0 {
		return errors.New("no running core process")
	}
	if err := verifyOpenDatabase(database, filepath.Join("/proc", pid, "fd")); err != nil {
		return err
	}
	current, err := systemctl(ctx, "show", "--property=MainPID", "--value", "conflux.service")
	if err != nil || strings.TrimSpace(current) != pid {
		return errors.New("core process changed during database check")
	}
	return nil
}

func verifyOpenDatabase(database, fdDir string) error {
	wanted, err := os.Lstat(database)
	if err != nil || !wanted.Mode().IsRegular() {
		return errors.New("configured database is not a regular file")
	}
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return errors.New("cannot verify running database")
	}
	for _, entry := range entries {
		info, err := os.Stat(filepath.Join(fdDir, entry.Name()))
		if err == nil && os.SameFile(wanted, info) {
			return nil
		}
	}
	return errors.New("updater database does not match the running core")
}

func verifyServiceDatabase(ctx context.Context, svc Service, database string) error {
	if verifier, ok := svc.(interface {
		VerifyDatabase(context.Context, string) error
	}); ok {
		return verifier.VerifyDatabase(ctx, database)
	}
	return nil
}
