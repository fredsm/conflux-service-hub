// Package core owns process-level component initialization and shutdown.
package core

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/cdncache"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/dataplane"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/httpflux"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/storage"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

type App struct {
	Store        *store.Store
	Vault        *store.Vault
	Library      *runtime.Library
	Orchestrator *orchestrator.Manager
	Plane        *dataplane.Manager
	Processing   *processing.Engine
	CheckStorage func(context.Context, string) (storage.Status, error)
}

func Open(ctx context.Context, databasePath string) (*App, error) {
	return OpenWithVault(ctx, databasePath, vault.DefaultKeyDir(databasePath))
}

func OpenWithVault(ctx context.Context, databasePath, keyDir string) (*App, error) {
	return OpenWithVaultAndProtected(ctx, databasePath, keyDir, nil)
}

func OpenWithVaultAndProtected(ctx context.Context, databasePath, keyDir string, protected []netip.AddrPort) (*App, error) {
	return OpenWithStorageRoots(ctx, databasePath, keyDir, protected, nil, nil)
}

// OpenWithStorageRoots accepts only deployment-provisioned exact roots.
// Managed resource registration cannot grant filesystem access.
func OpenWithStorageRoots(ctx context.Context, databasePath, keyDir string, protected []netip.AddrPort, approved, extraProtected []string) (*App, error) {
	approved = append([]string(nil), approved...)
	excluded := append([]string(nil), extraProtected...)
	for _, p := range []string{filepath.Dir(databasePath), keyDir} {
		absolute, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		excluded = append(excluded, absolute)
	}
	if len(approved) > 128 {
		return nil, storage.ErrDenied
	}
	seen := map[string]bool{}
	for _, p := range approved {
		if seen[p] {
			return nil, storage.ErrDenied
		}
		seen[p] = true
		if _, err := storage.New(connectivity.Storage{Root: p}, approved, excluded); err != nil {
			return nil, err
		}
	}
	s, err := store.Open(ctx, databasePath)
	if err != nil {
		return nil, err
	}
	v, err := store.OpenVault(ctx, s, vault.NewKeyring(keyDir), time.Now())
	if err != nil {
		s.Close()
		return nil, err
	}
	l := runtime.NewLibrary()
	binds := append([]netip.AddrPort(nil), protected...)
	if len(binds) == 0 {
		binds = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:8443"), netip.MustParseAddrPort("127.0.0.1:8444")}
	}
	if err = l.RegisterHTTPPreparation(func(ctx context.Context, d flux.Definition) (int64, error) {
		return v.PrepareHTTPDependencies(ctx, d, binds, time.Now())
	}); err != nil {
		s.Close()
		return nil, err
	}
	engine, err := processing.NewEngine(processing.DefaultMemoryBudget)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	if err = l.RegisterPipelinePreparation(func(ctx context.Context, id string, revision uint64) (*processing.Plan, error) {
		r, err := s.PipelineRevision(ctx, id, revision)
		if err != nil {
			return nil, err
		}
		return processing.Compile(r.Definition)
	}); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err = l.RegisterCryptoPreparation(v.PreparePipelineCrypto, v.RunPipelineCrypto); err != nil {
		_ = s.Close()
		return nil, err
	}
	m := orchestrator.New(s, l)
	plane, err := dataplane.New(v, m, m.Events, binds)
	if err != nil {
		s.Close()
		return nil, err
	}
	if err = l.RegisterHTTPProxy(func(d flux.Definition, p runtime.PreparedHTTP) (runtime.Instance, error) {
		return httpflux.NewPreparedProxy(d.ID, p, plane.DoFluxUpstream, engine, false)
	}); err != nil {
		s.Close()
		return nil, err
	}
	if err = l.RegisterAPIRelay(func(d flux.Definition, p runtime.PreparedHTTP) (runtime.Instance, error) {
		return httpflux.NewPreparedProxy(d.ID, p, plane.DoFluxUpstream, engine, true)
	}); err != nil {
		s.Close()
		return nil, err
	}
	for _, kind := range []string{flux.DirectHandlerType, flux.TransformType} {
		if err = l.RegisterDirect(kind, func(d flux.Definition, p runtime.PreparedDirect) (runtime.Instance, error) {
			return httpflux.NewDirect(d.ID, p, engine)
		}); err != nil {
			_ = plane.Close(ctx)
			_ = s.Close()
			return nil, err
		}
	}
	cacheBudget := &cdncache.Budget{}
	if err = l.RegisterCDN(func(ctx context.Context, d flux.Definition) (runtime.PreparedCDN, error) {
		pins, err := v.PrepareCDNSources(ctx, d, binds, time.Now())
		if err != nil {
			return runtime.PreparedCDN{}, err
		}
		check := func(ctx context.Context, lease runtime.HTTPLease) error {
			actual, ok := runtime.ActiveHTTPLease(ctx)
			if !ok || actual != lease || lease.FluxID != d.ID || lease.Revision == 0 {
				return storage.ErrDenied
			}
			if err := s.CheckCDNSources(ctx, d.ID, lease.Revision, pins, time.Now()); err != nil {
				return storage.ErrUnavailable
			}
			return nil
		}
		p := runtime.PreparedCDN{Check: check}
		for i, pin := range pins {
			if pin.Kind == connectivity.CachePolicyKind {
				policy := pin.CachePolicy
				p.CachePolicy = &policy
				p.CacheRevision = pin.Revision
				p.CacheRoot = filepath.Dir(databasePath)
				p.CacheBudget = cacheBudget
				continue
			}
			src := runtime.PreparedCDNSource{ID: pin.ID, Revision: pin.Revision, Cacheable: pin.Cacheable}
			if pin.Kind == flux.CDNRemote {
				index := i
				src.Fetch = func(ctx context.Context, lease runtime.HTTPLease, r *http.Request) (*http.Response, error) {
					return plane.DoCDNUpstream(ctx, lease, pins, index, r)
				}
			} else {
				root, err := storage.New(pin.Storage, approved, excluded)
				if err != nil {
					return p, err
				}
				src.Open = func(ctx context.Context, lease runtime.HTTPLease, name string) (storage.Object, error) {
					if err := check(ctx, lease); err != nil {
						return nil, err
					}
					return root.Open(ctx, name)
				}
				if len(pins) == 1 || len(pins) == 2 && pins[1].Kind == connectivity.CachePolicyKind {
					p.StorageRevision = pin.Revision
				}
			}
			p.Sources = append(p.Sources, src)
		}
		return p, nil
	}, func(d flux.Definition, p runtime.PreparedCDN) (runtime.Instance, error) {
		return httpflux.NewCDN(d.ID, p)
	}); err != nil {
		_ = plane.Close(ctx)
		_ = s.Close()
		return nil, err
	}
	probeSlots := make(chan struct{}, 4)
	checkStorage := func(ctx context.Context, id string) (storage.Status, error) {
		rec, err := s.Connectivity(ctx, id)
		if err != nil {
			return storage.Status{}, err
		}
		if rec.Definition.Storage == nil {
			return storage.Status{}, connectivity.ErrInvalid
		}
		def := *rec.Definition.Storage
		status := storage.Status{Revision: rec.Revision, Backend: def.Mode(), Code: "storage_denied"}
		root, err := storage.New(def, approved, excluded)
		if err != nil {
			return status, nil
		}
		select {
		case probeSlots <- struct{}{}:
			defer func() { <-probeSlots }()
		default:
			status.Code = "storage_busy"
			return status, nil
		}
		status.Code = "storage_unavailable"
		if err = root.Check(ctx); err == nil {
			status.Available = true
			status.Code = "ready"
		}
		return status, nil
	}
	a := &App{Store: s, Vault: v, Library: l, Orchestrator: m, Plane: plane, Processing: engine, CheckStorage: checkStorage}
	if err := m.Restore(ctx); err != nil {
		_ = a.Close()
		return nil, err
	}
	return a, nil
}

func (a *App) Health(ctx context.Context) error {
	if err := a.Store.Health(ctx); err != nil {
		return err
	}
	_, err := a.Vault.Status(ctx)
	return err
}

func (a *App) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return errors.Join(a.Plane.Close(ctx), a.Orchestrator.Close(ctx), a.Store.Close())
}
