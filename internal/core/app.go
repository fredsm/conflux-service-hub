// Package core owns process-level component initialization and shutdown.
package core

import (
	"context"
	"errors"
	"time"
 "net/netip"
 "github.com/fredsm/conflux-service-hub/internal/flux"
 "github.com/fredsm/conflux-service-hub/internal/vault"

	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

type App struct {
	Store *store.Store
 Vault *store.Vault
	Library *runtime.Library
	Orchestrator *orchestrator.Manager
}

func Open(ctx context.Context, databasePath string) (*App, error) {
	return OpenWithVault(ctx,databasePath,vault.DefaultKeyDir(databasePath))
}

func OpenWithVault(ctx context.Context,databasePath,keyDir string)(*App,error){
 return OpenWithVaultAndProtected(ctx,databasePath,keyDir,nil)
}

func OpenWithVaultAndProtected(ctx context.Context,databasePath,keyDir string,protected []netip.AddrPort)(*App,error){
 s, err := store.Open(ctx, databasePath)
	if err != nil { return nil, err }
	v,err:=store.OpenVault(ctx,s,vault.NewKeyring(keyDir),time.Now());if err!=nil{s.Close();return nil,err}
 l := runtime.NewLibrary()
 binds:=append([]netip.AddrPort(nil),protected...)
 if err=l.RegisterHTTPPreparation(func(ctx context.Context,d flux.Definition)(int64,error){return v.PrepareHTTPDependencies(ctx,d,binds,time.Now())});err!=nil{s.Close();return nil,err}
	m := orchestrator.New(s,l)
	a := &App{Store:s,Vault:v,Library:l,Orchestrator:m}
	if err := m.Restore(ctx); err != nil {
		_ = a.Close()
		return nil,err
	}
	return a,nil
}

func(a *App) Health(ctx context.Context)error{if err:=a.Store.Health(ctx);err!=nil{return err};_,err:=a.Vault.Status(ctx);return err}

func (a *App) Close() error {
	ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
	defer cancel()
	return errors.Join(a.Orchestrator.Close(ctx),a.Store.Close())
}
