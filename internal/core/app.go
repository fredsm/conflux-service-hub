// Package core owns process-level component initialization and shutdown.
package core

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

type App struct {
	Store *store.Store
}

func Open(ctx context.Context, databasePath string) (*App, error) {
	s, err := store.Open(ctx, databasePath)
	if err != nil {
		return nil, err
	}
	return &App{Store: s}, nil
}

func (a *App) Close() error { return a.Store.Close() }
