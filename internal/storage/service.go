package storage

import (
	"context"
	"strings"
	"sync"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

const (
	GlobalReaderLimit   = 256
	ResourceReaderLimit = 64
)

// Service owns process-wide reader admission across all Fluxes and revisions.
// File scopes use separate directory and writer budgets; the CDN read scope
// never exposes these operations.
type Service struct {
	approved, protected []string
	writable map[string]bool
	directories, writers map[string]int
	activeDirectories, activeWriters int
	fileMu sync.Mutex
	mu                  sync.Mutex
	active              int
	readers             map[string]int
	probes              chan struct{}
}

func NewService(approved, protected []string) (*Service, error) {
	return NewServiceWithWritableRoots(approved, nil, protected)
}

// NewServiceWithWritableRoots is for trusted deployment configuration only.
// The existing core constructor still supplies no write roots in 8D–8F.
func NewServiceWithWritableRoots(approved, writable, protected []string) (*Service, error) {
	if len(approved) > 128 || len(writable) > 128 {
		return nil, ErrDenied
	}
	s := &Service{approved: append([]string(nil), approved...), protected: append([]string(nil), protected...), readers: make(map[string]int), probes: make(chan struct{}, 4), writable: map[string]bool{}, directories: map[string]int{}, writers: map[string]int{}}
	seen := make(map[string]bool)
	for _, p := range s.approved {
		if seen[p] {
			return nil, ErrDenied
		}
		seen[p] = true
		if _, err := New(connectivity.Storage{Root: p}, s.approved, s.protected); err != nil {
			return nil, err
		}
	}
	for _, p := range writable {
		if !seen[p] || s.writable[p] { return nil, ErrDenied }
		s.writable[p] = true
	}
	return s, nil
}

// Resource holds immutable registry metadata, never a credential.
type Resource struct {
	ID         string
	Revision   int64
	Definition connectivity.Storage
}

type ReadScope struct {
	service   *Service
	resource  Resource
	root      *Root
	prefix    string
	authorize func(context.Context, string) error
}

// PrepareRead requires a live operation authorization callback. No filesystem
// IO occurs during preparation. Names are already mapped relative to the root.
func (s *Service) PrepareRead(resource Resource, prefix string, authorize func(context.Context, string) error) (*ReadScope, error) {
	if !connectivity.ValidID(resource.ID) || resource.Revision < 1 || authorize == nil || prefix != "" && !connectivity.ValidObjectPath(prefix) {
		return nil, ErrDenied
	}
	root, err := New(resource.Definition, s.approved, s.protected)
	if err != nil {
		return nil, err
	}
	return &ReadScope{service: s, resource: resource, root: root, prefix: prefix, authorize: authorize}, nil
}

func (s *Service) acquire(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= GlobalReaderLimit || s.readers[id] >= ResourceReaderLimit {
		return false
	}
	s.active++
	s.readers[id]++
	return true
}

func (s *Service) release(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	s.readers[id]--
	if s.readers[id] == 0 {
		delete(s.readers, id)
	}
}

func (s *ReadScope) Open(ctx context.Context, name string) (Object, error) {
	if !connectivity.ValidObjectPath(name) {
		return nil, ErrInvalidPath
	}
	if s.prefix != "" && !strings.HasPrefix(name, s.prefix+"/") {
		return nil, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.authorize(ctx, name); err != nil {
		return nil, err
	}
	if !s.service.acquire(s.resource.ID) {
		return nil, ErrBusy
	}
	obj, err := s.root.Open(ctx, name)
	if err != nil {
		s.service.release(s.resource.ID)
		return nil, err
	}
	return &scopedObject{Object: obj, release: func() { s.service.release(s.resource.ID) }}, nil
}

// Stat uses the identical authorization, descriptor and budget as Open.
func (s *ReadScope) Stat(ctx context.Context, name string) (Metadata, error) {
	obj, err := s.Open(ctx, name)
	if err != nil {
		return Metadata{}, err
	}
	meta := obj.Metadata()
	return meta, obj.Close()
}

type scopedObject struct {
	Object
	once    sync.Once
	release func()
	err     error
}

func (o *scopedObject) Close() error {
	o.once.Do(func() { defer o.release(); o.err = o.Object.Close() })
	return o.err
}

func (s *Service) Probe(ctx context.Context, resource Resource) Status {
	status := Status{Revision: resource.Revision, Backend: resource.Definition.Mode(), Code: "storage_denied"}
	if !connectivity.ValidID(resource.ID) || resource.Revision < 1 {
		return status
	}
	root, err := New(resource.Definition, s.approved, s.protected)
	if err != nil {
		return status
	}
	status.Capabilities = root.Capabilities()
	status.ReaderLimit = ResourceReaderLimit
	status.GlobalReaderLimit = GlobalReaderLimit
	s.mu.Lock()
	status.ActiveReaders = s.readers[resource.ID]
	status.GlobalActiveReaders = s.active
	s.mu.Unlock()
	select {
	case s.probes <- struct{}{}:
		defer func() { <-s.probes }()
	default:
		status.Code = "storage_busy"
		return status
	}
	status.Code = "storage_unavailable"
	if err = root.Check(ctx); err == nil {
		status.Available = true
		status.Code = "ready"
	}
	return status
}

// ValidateFilePreparation checks the deployment boundary without opening a
// filesystem or granting an operation capability.
func(s *Service) ValidateFilePreparation(r Resource,sh ShareResource)error{
	_,e:=s.PrepareFiles(r,sh,func(context.Context,FileOperation)error{return ErrDenied},func(context.Context,ReservationRequest)(func(MutationOutcome)error,error){return nil,ErrDenied})
	return e
}
