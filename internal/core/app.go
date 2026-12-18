// Package core owns process-level component initialization and shutdown.
package core

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/dataplane"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/httpflux"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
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
}

func Open(ctx context.Context, databasePath string) (*App, error) {
	return OpenWithVault(ctx, databasePath, vault.DefaultKeyDir(databasePath))
}

func OpenWithVault(ctx context.Context, databasePath, keyDir string) (*App, error) {
	return OpenWithVaultAndProtected(ctx, databasePath, keyDir, nil)
}

func OpenWithVaultAndProtected(ctx context.Context, databasePath, keyDir string, protected []netip.AddrPort) (*App, error) {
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
	a := &App{Store: s, Vault: v, Library: l, Orchestrator: m, Plane: plane, Processing: engine}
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
