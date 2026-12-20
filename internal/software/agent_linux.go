//go:build linux

package software

import (
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"strings"
	"time"
)

func pendingHostRequest(id string) (*LifecycleRequest, error) {
	parent, e := trustedInstallDir(ActiveRoot)
	if e != nil {
		return nil, e
	}
	defer unix.Close(parent)
	fd, e := unix.Openat(parent, id, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&07777 != 0755 {
		return nil, ErrInvalid
	}
	raw, e := readRootFile(fd, "journal.json", 256<<10)
	if errors.Is(e, unix.ENOENT) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var j LifecycleJournal
	if json.Unmarshal(raw, &j) != nil || j.Sequence == 0 || j.Pending != nil && !j.Pending.Valid() {
		return nil, ErrInvalid
	}
	return j.Pending, nil
}

// RunOnlineLifecycle polls once; the host may schedule this fixed executable.
// No remote command, path, unit or shell is accepted. Recovery precedes network
// access when a local journal is pending.
func RunOnlineLifecycle(ctx context.Context, id string) (*LifecycleReceipt, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || !ValidID(id) {
		return nil, ErrInvalid
	}
	targets, e := LoadInstallTargets()
	if e != nil {
		return nil, e
	}
	t, e := FindInstallTarget(targets, id)
	if e != nil || t.Lifecycle == nil || t.Lifecycle.Online == nil {
		return nil, ErrInvalid
	}
	// Local restoration is allowed even with a missing/revoked bearer token.
	pending, e := pendingHostRequest(id)
	if e != nil {
		return nil, e
	}
	var recovered *LifecycleReceipt
	if pending != nil {
		r, e := runHostLifecycle(ctx, id, *pending, true, nil)
		if e != nil {
			return nil, e
		}
		recovered = &r
	}
	fd, e := trustedInstallDir(LifecycleKeyDir)
	if e != nil {
		return recovered, e
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&07777 != 0700 {
		return recovered, ErrInvalid
	}
	raw, e := readRootFile(fd, id+".token", 512)
	if e != nil {
		return recovered, e
	}
	defer clear(raw)
	a, e := newLifecycleAgentHTTP(t, strings.TrimSpace(string(raw)))
	if e != nil {
		return recovered, e
	}
	// Use a fresh bounded context for receipt delivery after local recovery or
	// cancellation; signed journals survive a lost HTTP reply.
	if recovered != nil {
		send, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, e = a.post(send, "receipt", *recovered, nil)
		return recovered, e
	}
	var claim AgentClaim
	found, e := a.post(ctx, "claim", nil, &claim)
	if e != nil || !found {
		return nil, e
	}
	if !claim.Valid(t) {
		return nil, ErrInvalid
	}
	req := claim.Request
	admit := func(c context.Context) error {
		_, e := a.post(c, "admit", AgentAdmission{OperationID: req.ID, RequestHash: req.Hash()}, nil)
		return e
	}
	r, e := runHostLifecycle(ctx, id, req, claim.Mode == "recover-only", admit)
	if e != nil {
		return nil, e
	}
	send, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, e = a.post(send, "receipt", r, nil)
	return &r, e
}
