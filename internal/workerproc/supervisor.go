package workerproc

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/workeripc"
)

const (
	MaxProcesses   = 64
	StartupTimeout = 10 * time.Second
	ShutdownGrace  = 2 * time.Second
)
const (
	Starting = "starting"
	Ready    = "ready"
	Stopping = "stopping"
	Stopped  = "stopped"
	Failed   = "failed"
)

var (
	ErrConflict = errors.New("worker assignment already reserved")
	ErrClosed   = errors.New("worker supervisor closed")
	ErrNotFound = errors.New("worker not found")
	ErrFailed   = errors.New("worker process failed")
)

type Status struct {
	Plan      workeripc.Plan `json:"plan"`
	PID       int            `json:"pid,omitempty"`
	State     string         `json:"state"`
	Detail    string         `json:"detail,omitempty"`
	StartedAt time.Time      `json:"started_at"`
	EndedAt   time.Time      `json:"ended_at,omitempty"`
}
type entry struct {
	status      Status
	cancel      context.CancelFunc
	ready, done chan struct{}
	path        string
	life        context.Context
}
type Supervisor struct {
	mu               sync.Mutex
	ctx              context.Context
	cancel           context.CancelFunc
	broker           *workeripc.Broker
	path             string
	entries          map[string]*entry
	wg               sync.WaitGroup
	closeOnce        sync.Once
	serverDone, done chan struct{}
}

func Open(ctx context.Context, path string, b *workeripc.Broker) (*Supervisor, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if b == nil {
		return nil, workeripc.ErrDenied
	}
	lifetime, cancel := context.WithCancel(context.Background())
	s := &Supervisor{ctx: lifetime, cancel: cancel, broker: b, path: path, entries: map[string]*entry{}, serverDone: make(chan struct{}), done: make(chan struct{})}
	bound := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		defer close(s.serverDone)
		defer cancel()
		result <- workeripc.ServeReady(lifetime, path, b, bound)
	}()
	startup, stop := context.WithTimeout(ctx, StartupTimeout)
	defer stop()
	select {
	case <-bound:
		if startup.Err() == nil && lifetime.Err() == nil {
			return s, nil
		}
	case e := <-result:
		cancel()
		if e == nil {
			e = workeripc.ErrUnavailable
		}
		return nil, e
	case <-startup.Done():
	}
	cancel()
	<-s.serverDone
	return nil, workeripc.ErrUnavailable
}
func active(state string) bool { return state == Starting || state == Ready || state == Stopping }
func overlap(a, b workeripc.Plan) bool {
	if a.WorkerID == b.WorkerID || a.GroupID != "" && a.GroupID == b.GroupID {
		return true
	}
	for _, x := range a.Assignments {
		for _, y := range b.Assignments {
			if x.FluxID == y.FluxID {
				return true
			}
		}
	}
	return false
}

// Start reserves a plan for the entire child lifetime (not merely the
// registration TTL). No duplicate Flux/group can launch while it is active.
func (s *Supervisor) Start(ctx context.Context, p workeripc.Plan) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if p.Validate() != nil {
		return workeripc.ErrDenied
	}
	p = p.Clone()
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return ErrClosed
	}
	for _, r := range s.entries {
		if active(r.status.State) && overlap(r.status.Plan, p) {
			s.mu.Unlock()
			return ErrConflict
		}
	}
	// Retain bounded completed history, evicting the oldest terminal entry only.
	if s.entries[p.WorkerID] == nil && len(s.entries) >= MaxProcesses {
		victim := ""
		var when time.Time
		for id, r := range s.entries {
			if !active(r.status.State) && (victim == "" || r.status.EndedAt.Before(when) || r.status.EndedAt.Equal(when) && id < victim) {
				victim = id
				when = r.status.EndedAt
			}
		}
		if victim == "" {
			s.mu.Unlock()
			return ErrConflict
		}
		delete(s.entries, victim)
	}
	life, cancel := context.WithCancel(s.ctx)
	r := &entry{status: Status{Plan: p, State: Starting, StartedAt: time.Now().UTC()}, cancel: cancel, life: life, ready: make(chan struct{}), done: make(chan struct{})}
	s.entries[p.WorkerID] = r
	s.wg.Add(1)
	s.mu.Unlock()
	go s.run(life, r)
	select {
	case <-r.ready:
		s.mu.Lock()
		ok := r.status.State == Ready
		s.mu.Unlock()
		if ctx.Err() != nil {
			cancel()
			return ctx.Err()
		}
		if ok {
			return nil
		}
		return ErrFailed
	case <-r.done:
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrFailed
	case <-ctx.Done():
		cancel()
		return ctx.Err()
	}
}
func (s *Supervisor) run(ctx context.Context, r *entry) {
	defer s.wg.Done()
	defer close(r.done)
	defer r.cancel()
	p := r.status.Plan
	detail := runProcess(ctx, s.path, s.broker, p, func(pid int) { s.mu.Lock(); r.status.PID = pid; s.mu.Unlock() }, func(path string) bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ctx.Err() != nil || r.status.State != Starting {
			return false
		}
		r.path = path
		r.status.State = Ready
		close(r.ready)
		return true
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	r.status.EndedAt = time.Now().UTC()
	if ctx.Err() != nil {
		r.status.State = Stopped
		r.status.Detail = ""
		if detail == "forced_stop" {
			r.status.Detail = detail
		}
	} else {
		r.status.State = Failed
		r.status.Detail = detail
		if detail == "" {
			r.status.Detail = "unexpected_exit"
		}
	}
}
func (s *Supervisor) Status(id string) (Status, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.entries[id]
	if r == nil {
		return Status{}, false
	}
	v := r.status
	v.Plan = v.Plan.Clone()
	return v, true
}
func (s *Supervisor) List() []Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Status, 0, len(s.entries))
	for _, r := range s.entries {
		v := r.status
		v.Plan = v.Plan.Clone()
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Plan.WorkerID < out[j].Plan.WorkerID })
	return out
}
func (s *Supervisor) Stop(ctx context.Context, id string) error {
	s.mu.Lock()
	r := s.entries[id]
	if r == nil {
		s.mu.Unlock()
		return ErrNotFound
	}
	if active(r.status.State) {
		r.status.State = Stopping
		r.cancel()
	}
	s.mu.Unlock()
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops all children and the socket, reaping before completion. A
// cancelled caller can wait again; closing never re-enables the supervisor.
func (s *Supervisor) Close(ctx context.Context) error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.cancel()
		for _, r := range s.entries {
			if active(r.status.State) {
				r.status.State = Stopping
				r.cancel()
			}
		}
		s.mu.Unlock()
		go func() { s.wg.Wait(); <-s.serverDone; close(s.done) }()
	})
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Dispatch routes only an exact currently reserved revision to its authenticated
// process. There is no worker-ID supplied by the client and no fallback.
func (s *Supervisor) Dispatch(ctx context.Context, q workeripc.DispatchRequest, w http.ResponseWriter, limit int64, guard workeripc.DispatchGuard) (bool, error) {
	if guard == nil {
		return false, workeripc.ErrDenied
	}
	s.mu.Lock()
	var path string
	var peer workeripc.Peer
	var life context.Context
	for _, r := range s.entries {
		if r.status.State != Ready || r.life.Err() != nil {
			continue
		}
		for _, a := range r.status.Plan.Assignments {
			if a == q.Assignment {
				path = r.path
				peer = childPeer(r.status.PID)
				life = r.life
			}
		}
	}
	s.mu.Unlock()
	if path == "" || life == nil {
		return false, ErrNotFound
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(life, cancel)
	defer stop()
	if life.Err() != nil {
		return false, ErrClosed
	}
	return workeripc.ExchangeGuarded(ctx, path, peer, q, w, limit, guard)
}

func (s *Supervisor) Available() bool { return s.ctx.Err() == nil }
