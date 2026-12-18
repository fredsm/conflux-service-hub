package runtime

import (
	"context"
	"errors"
	"fmt"
	"net/http"
 "github.com/fredsm/conflux-service-hub/internal/connectivity"
	"sync"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

type slot struct {
	instance  Instance
	status    Status
	requestMu sync.Mutex
	requests  int
	idle      chan struct{}
}

type EmbeddedExecutor struct {
	mu      sync.Mutex
	library *Library
	slots   map[string]*slot
}

func NewEmbedded(l *Library) *EmbeddedExecutor {
	return &EmbeddedExecutor{library: l, slots: make(map[string]*slot)}
}

var _ ServiceExecutor = (*EmbeddedExecutor)(nil)

// Apply prepares a replacement before touching the old instance. If starting
// the replacement fails, attempt to restore the old instance. Report failed
// recovery rather than claiming the old revision is running.
func (e *EmbeddedExecutor) Apply(ctx context.Context, d flux.Definition, rev uint64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if rev == 0 {
		return fmt.Errorf("revision required")
	}
	old := e.slots[d.ID]
	if old != nil && rev <= old.status.Revision {
		return fmt.Errorf("stale revision")
	}
	next, err := e.library.PrepareContext(ctx, d)
	if err != nil {
		return err
	}
	wasRunning := old != nil && old.status.State == flux.Running
	if old != nil && old.status.State == flux.Failed {
		return fmt.Errorf("failed instance requires recovery")
	}
	if wasRunning {
		if err := old.waitIdle(ctx); err != nil {
			return err
		}
		if err := old.instance.Stop(ctx); err != nil {
			return err
		}
		old.status.State = flux.Stopped
	}
	if d.Enabled {
		if err := next.Start(ctx); err != nil {
			if wasRunning {
				// The caller provides a bounded context; restoration gets its own deadline.
				recovery, cancel := recoveryContext()
				defer cancel()
				if restore := old.instance.Start(recovery); restore != nil {
					old.status.State = flux.Failed
					old.status.Detail = "replacement and recovery failed"
					return errors.Join(err, restore)
				}
				old.status.State = flux.Running
			}
			return err
		}
	}
	state := flux.Stopped
	if d.Enabled {
		state = flux.Running
	}
	e.slots[d.ID] = &slot{instance: next, status: Status{ID: d.ID, State: state, Revision: rev}}
	return nil
}

func (e *EmbeddedExecutor) Start(ctx context.Context, id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.slots[id]
	if s == nil {
		return fmt.Errorf("unknown Flux")
	}
	if s.status.State == flux.Running {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.instance.Start(ctx); err != nil {
		s.status.State = flux.Failed
		s.status.Detail = "start failed"
		return err
	}
	s.status.State = flux.Running
	s.status.Detail = ""
	return nil
}

func (e *EmbeddedExecutor) Stop(ctx context.Context, id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.slots[id]
	if s == nil {
		return fmt.Errorf("unknown Flux")
	}
	if s.status.State == flux.Stopped {
		return nil
	}
	if err := s.waitIdle(ctx); err != nil {
		return err
	}
	if err := s.instance.Stop(ctx); err != nil {
		return err
	}
	s.status.State = flux.Stopped
	s.status.Detail = ""
	return nil
}

func (e *EmbeddedExecutor) Status(ctx context.Context, id string) (Status, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Status{}, err
	}
	if s := e.slots[id]; s != nil {
		return s.status, nil
	}
	return Status{}, fmt.Errorf("unknown Flux")
}

func (e *EmbeddedExecutor) Close(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var result error
	for _, s := range e.slots {
		if s.status.State == flux.Stopped {
			continue
		}
		if err := s.waitIdle(ctx); err != nil {
			result = errors.Join(result, err)
			continue
		}
		if err := s.instance.Stop(ctx); err != nil {
			result = errors.Join(result, err)
			continue
		}
		s.status.State = flux.Stopped
	}
	return result
}

// beginRequest is called with the executor lock held so a stopping or
// replaced instance cannot acquire new leases. Release never requires the
// executor lock; lifecycle operations can wait with a bounded context.
func (s *slot) beginRequest() {
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	if s.requests == 0 {
		s.idle = make(chan struct{})
	}
	s.requests++
}
func (s *slot) endRequest() {
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	s.requests--
	if s.requests == 0 {
		close(s.idle)
	}
}
func (s *slot) waitIdle(ctx context.Context) error {
	s.requestMu.Lock()
	idle := s.idle
	active := s.requests
	s.requestMu.Unlock()
	if active == 0 {
		return ctx.Err()
	}
	select {
	case <-idle:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// DispatchHTTP reaches only the exact running revision of an explicitly
// registered HTTP-capable instance. Existing non-HTTP capabilities and
// unfinished roadmap capabilities cannot receive requests. No executor lock
// is held across the handler; the request lease protects its lifetime.
func (e *EmbeddedExecutor) DispatchHTTP(id string, revision uint64, w http.ResponseWriter, r *http.Request) bool {
	e.mu.Lock()
	s := e.slots[id]
	if r.Context().Err() != nil || s == nil || s.status.State != flux.Running || s.status.Revision != revision {
		e.mu.Unlock()
		return false
	}
	handler, ok := s.instance.(http.Handler)
	if !ok {
		e.mu.Unlock()
		return false
	}
	s.beginRequest()
	e.mu.Unlock()
	defer s.endRequest()
	// Preserve the legacy listener limit for any HTTP-capable instance
	// that has not explicitly taken responsibility for its own byte limits.
	if owner, ok := handler.(interface{ ManagesHTTPBodyLimits() bool }); (!ok || !owner.ManagesHTTPBodyLimits()) && r.Body != nil && r.Body != http.NoBody {
		r = r.WithContext(r.Context())
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	}
	ctx := context.WithValue(r.Context(), leaseKey{}, HTTPLease{FluxID: id, Revision: revision})
	route,_:=AdmittedRoute(ctx)
 if r.URL != nil && (r.URL.RawPath == "" && r.URL.EscapedPath() == r.URL.Path || route.Action=="webdav" && connectivity.CanonicalDAVURL(r.URL)) {
		ctx = context.WithValue(ctx, requestPathKey{}, r.URL.Path)
	} else {
		ctx = context.WithValue(ctx, requestPathKey{}, "")
	}
	handler.ServeHTTP(w, r.WithContext(ctx))
	return true
}
