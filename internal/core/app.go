// Package core owns process-level component initialization and shutdown.
package core

import (
	"context"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

type App struct {
	Store *store.Store
	Library *runtime.Library
	Orchestrator *orchestrator.Manager
}

func Open(ctx context.Context, databasePath string) (*App, error) {
	s, err := store.Open(ctx, databasePath)
	if err != nil { return nil, err }
	l := runtime.NewLibrary()
	m := orchestrator.New(s,l)
	a := &App{Store:s,Library:l,Orchestrator:m}
	if err := m.Restore(ctx); err != nil {
		_ = a.Close()
		return nil,err
	}
	return a,nil
}

func (a *App) Close() error {
	ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
	defer cancel()
	return errors.Join(a.Orchestrator.Close(ctx),a.Store.Close())
}
