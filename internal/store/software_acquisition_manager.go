package store

import (
	"context"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/reliability"
	"io"
	"sync"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/software"
)

// AcquisitionManager owns one bounded acquisition at a time. Remote jobs
// execute asynchronously; manual jobs accept sequential authenticated chunks.
// Every terminal operation is durable; interrupted jobs are never replayed.
type AcquisitionManager struct {
	s             *Store
	v             *Vault
	repo          *software.Repository
	mu            sync.Mutex
	active        string
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	closed, dirty bool
	closeDone     chan struct{}
	closeErr      error
	readers       int
}

func OpenAcquisitionManager(ctx context.Context, s *Store, v *Vault, root string) (*AcquisitionManager, error) {
	if s == nil || v == nil || v.s != s {
		return nil, software.ErrInvalid
	}
	repo, e := software.OpenRepository(root)
	if e != nil {
		return nil, e
	}
	if e = s.recoverAcquisitions(ctx, repo, time.Now()); e != nil {
		repo.Close()
		return nil, e
	}
	// Schema 17 already exists on installed systems. Enable the reserved action
	// only for the explicit administrator role when the runtime is opted in.
	if _, e = s.db.ExecContext(ctx, "INSERT INTO permissions(role_id,permission) VALUES('administrator','management.software.release.acquire'),('administrator','management.software.artifact.publish') ON CONFLICT DO NOTHING"); e != nil {
		repo.Close()
		return nil, e
	}
	return &AcquisitionManager{s: s, v: v, repo: repo}, nil
}
func (m *AcquisitionManager) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), reliability.ShutdownBudget)
	defer cancel()
	return m.CloseContext(ctx)
}

// Stop new admissions, cancel the remote job and wait for active readers.
// A timed-out caller may wait again; only the one finalizer closes the repo.
func (m *AcquisitionManager) CloseContext(ctx context.Context) error {
	if err := reliability.Lock(ctx, &m.mu); err != nil {
		return err
	}
	if !m.closed {
		m.closed = true
		if m.cancel != nil {
			m.cancel()
		}
		m.closeDone = make(chan struct{})
		go func() { m.wg.Wait(); m.closeErr = m.repo.Close(); close(m.closeDone) }()
	}
	done := m.closeDone
	m.mu.Unlock()
	if err := reliability.Wait(ctx, done); err != nil {
		return err
	}
	return m.closeErr
}
func (m *AcquisitionManager) Start(ctx context.Context, a SessionActor, r software.AcquisitionRequest) (software.Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.dirty || m.active != "" {
		return software.Job{}, software.ErrBusy
	}
	j, e := m.s.beginAcquisition(ctx, a, r, time.Now())
	if e != nil {
		return j, e
	}
	reserve := j.ExpectedSize
	if reserve == 0 {
		reserve = software.MaxAcquisitionBytes
	}
	if e = m.repo.Reserve(reserve); e != nil {
		m.dirty = m.fail(j, e, false)
		return software.Job{}, e
	}
	if j.Manual {
		return j, nil
	}
	run, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	m.active = j.ID
	m.cancel = cancel
	m.wg.Add(1)
	a.TokenHash = append([]byte(nil), a.TokenHash...)
	go func() {
		defer m.wg.Done()
		defer clear(a.TokenHash)
		defer cancel()
		dirty, e := m.remote(run, a, j)
		if e != nil && run.Err() != nil {
			e = run.Err()
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if e != nil {
			dirty = m.fail(j, e, dirty) || dirty
		}
		m.dirty = m.dirty || dirty
		m.active = ""
		m.cancel = nil
	}()
	return j, nil
}

// fail is independent of a cancelled HTTP/download context. Unknown durable
// results leave the repository blocked until startup recovery.
func (m *AcquisitionManager) fail(j software.Job, cause error, dirty bool) bool {
	if e := m.repo.RemoveStage(j.ID); e != nil {
		dirty = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	current, e := m.s.AcquisitionJob(ctx, j.ID)
	if e != nil {
		return true
	}
	if current.State != software.Pending && current.State != software.Running {
		return dirty
	}
	current.State = software.Failed
	current.Outcome = "acquisition-failed"
	if errors.Is(cause, context.Canceled) {
		current.State = software.Cancelled
		current.Outcome = "cancelled"
	}
	if dirty {
		current.State = software.RecoveryRequired
		current.Outcome = "recovery-required"
	}
	if e = m.s.updateAcquisition(ctx, current, time.Now()); e != nil {
		return true
	}
	return dirty
}
func (m *AcquisitionManager) guard(ctx context.Context, a SessionActor, j software.Job) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	_, e := m.s.checkAcquisition(ctx, a, j.Request, time.Now())
	return e
}
func (m *AcquisitionManager) remote(ctx context.Context, a SessionActor, j software.Job) (bool, error) {
	scope, e := m.s.checkAcquisition(ctx, a, j.Request, time.Now())
	if e != nil {
		return false, e
	}
	reg, token, e := m.s.metadataToken(ctx, m.v, a, j.Request.SoftwareID, j.Request.Revision, time.Now())
	if e != nil {
		return false, e
	}
	defer clear(token)
	j.State = software.Running
	if e = m.s.updateAcquisition(ctx, j, time.Now()); e != nil {
		return false, e
	}
	resp, e := software.OpenArtifact(ctx, reg, scope.asset, token, func() error { return m.guard(ctx, a, j) })
	if e != nil {
		return false, e
	}
	defer resp.Body.Close()
	clear(token)
	f, e := m.repo.Stage(j.ID, true)
	if e != nil {
		return false, e
	}
	limit := j.ExpectedSize
	if limit == 0 {
		limit = software.MaxAcquisitionBytes
	}
	buf := make([]byte, 64<<10)
	var last int64
	lastAt := time.Now()
	for {
		if e = ctx.Err(); e != nil {
			f.Close()
			return false, e
		}
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if int64(n) > limit-j.Received {
				f.Close()
				return false, software.ErrLimit
			}
			if e = m.repo.Reserve(int64(n)); e != nil {
				f.Close()
				return false, e
			}
			k, we := f.Write(buf[:n])
			if we != nil || k != n {
				f.Close()
				return false, software.ErrProvider
			}
			j.Received += int64(n)
		}
		if j.Received-last >= 1<<20 || time.Since(lastAt) >= time.Second {
			if e = m.guard(ctx, a, j); e != nil {
				f.Close()
				return false, e
			}
			if e = m.s.updateAcquisition(ctx, j, time.Now()); e != nil {
				f.Close()
				return false, e
			}
			last = j.Received
			lastAt = time.Now()
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			f.Close()
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			return false, software.ErrProvider
		}
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return false, e
	}
	if e = f.Close(); e != nil {
		return false, e
	}
	if e = m.s.updateAcquisition(ctx, j, time.Now()); e != nil {
		return false, e
	}
	return m.finish(ctx, a, j)
}
func (m *AcquisitionManager) finish(ctx context.Context, a SessionActor, j software.Job) (bool, error) {
	f, e := m.repo.Stage(j.ID, false)
	if e != nil {
		return false, e
	}
	digest, size, e := software.ArtifactDigest(software.ContextReader{Context: ctx, Reader: f}, software.MaxAcquisitionBytes)
	ce := f.Close()
	if e != nil {
		return false, e
	}
	if ce != nil {
		return false, ce
	}
	if size != j.Received {
		return false, software.ErrInvalid
	}
	scope, key, e := m.s.acquisitionKey(ctx, m.v, a, j, time.Now())
	if e != nil {
		return false, e
	}
	evidence := software.VerifyAcquisition(scope.snapshot.definition.Definition, scope.candidate, scope.asset, j.Request, digest, size, key)
	if e = m.guard(ctx, a, j); e != nil {
		return false, e
	}
	if e = m.repo.Promote(ctx, j.ID, digest, size); e != nil {
		return true, e
	}
	if e = m.s.finalizeAcquisition(ctx, a, j, evidence, time.Now()); e != nil {
		return true, e
	}
	return false, nil
}

// Chunk accepts at most 1 MiB at an exact acknowledged offset. The declared
// size determines completion. Fsync precedes durable acknowledgment; the
// initial checkpoint deliberately fails incomplete jobs after daemon restart.
func (m *AcquisitionManager) Chunk(ctx context.Context, a SessionActor, id string, offset int64, body io.Reader) (software.Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.dirty || m.active != "" {
		return software.Job{}, software.ErrBusy
	}
	j, e := m.s.AcquisitionJob(ctx, id)
	if e != nil {
		return j, e
	}
	if !j.Manual || j.State != software.Pending || j.Received != offset {
		return j, ErrConflict
	}
	if e = m.s.authorizeJobControl(ctx, a, j, time.Now()); e != nil {
		return j, e
	}
	if e = m.guard(ctx, a, j); e != nil {
		return j, e
	}
	data, e := io.ReadAll(io.LimitReader(body, software.MaxManualChunk+1))
	if e != nil || len(data) == 0 || len(data) > software.MaxManualChunk || int64(len(data)) > j.ExpectedSize-j.Received {
		return j, software.ErrInvalid
	}
	if e = m.repo.Reserve(int64(len(data))); e != nil {
		return j, e
	}
	f, e := m.repo.Stage(j.ID, j.Received == 0)
	if e != nil {
		m.dirty = m.fail(j, e, false)
		return j, e
	}
	st, e := f.Stat()
	if e != nil || st.Size() != j.Received {
		f.Close()
		m.dirty = m.fail(j, software.ErrInvalid, true)
		return j, software.ErrInvalid
	}
	if _, e = f.Seek(j.Received, io.SeekStart); e != nil {
		f.Close()
		m.dirty = m.fail(j, e, false)
		return j, e
	}
	n, e := f.Write(data)
	if e == nil && n != len(data) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		m.dirty = m.fail(j, e, false)
		return j, e
	}
	j.Received += int64(n)
	if e = m.guard(ctx, a, j); e == nil {
		e = m.s.updateAcquisition(ctx, j, time.Now())
	}
	if e != nil {
		m.dirty = m.fail(j, e, false)
		return j, e
	}
	if j.Received == j.ExpectedSize {
		dirty, err := m.finish(ctx, a, j)
		if err != nil {
			m.dirty = m.fail(j, err, dirty) || dirty
			return j, err
		}
		return m.s.AcquisitionJob(ctx, id)
	}
	return m.s.AcquisitionJob(ctx, id)
}
func (m *AcquisitionManager) Cancel(ctx context.Context, a SessionActor, id string) (software.Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return software.Job{}, software.ErrBusy
	}
	j, e := m.s.AcquisitionJob(ctx, id)
	if e != nil {
		return j, e
	}
	if e = m.s.authorizeJobControl(ctx, a, j, time.Now()); e != nil {
		return j, e
	}
	if j.State != software.Pending && j.State != software.Running {
		return j, ErrConflict
	}
	if m.active == id && m.cancel != nil {
		m.cancel()
		return j, nil
	}
	if !j.Manual {
		return j, ErrConflict
	}
	m.dirty = m.fail(j, context.Canceled, false) || m.dirty
	return m.s.AcquisitionJob(ctx, id)
}
