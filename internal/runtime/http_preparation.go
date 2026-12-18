package runtime

import (
	"context"
	"errors"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

// HTTPDependencyResolver is injected by core before restoration. It may
// inspect only declared dependencies; it must not return secrets, open
// network connections, or expose an unrestricted store/transport handle.
type HTTPDependencyResolver func(context.Context, flux.Definition) (int64, error)

type PreparedHTTP struct {
	Settings         flux.HTTPSettings
	UpstreamRevision int64
	Pipelines        PreparedPipelines
}

func (l *Library) RegisterHTTPPreparation(resolver HTTPDependencyResolver) error {
	if resolver == nil {
		return errors.New("HTTP dependency resolver required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.httpResolver != nil {
		return errors.New("HTTP dependency resolver already registered")
	}
	l.httpResolver = resolver
	return nil
}

// PrepareHTTP validates declared configuration independently of availability.
func (l *Library) PrepareHTTP(ctx context.Context, d flux.Definition) (PreparedHTTP, error) {
	settings, err := flux.HTTPSettingsFor(d)
	if err != nil {
		return PreparedHTTP{}, err
	}
	pipelines, err := l.preparePipelines(ctx, d)
	if err != nil {
		return PreparedHTTP{}, err
	}
	l.mu.RLock()
	resolver := l.httpResolver
	l.mu.RUnlock()
	if resolver == nil {
		return PreparedHTTP{}, errors.New("HTTP dependency resolver unavailable")
	}
	revision, err := resolver(ctx, d)
	if err != nil {
		return PreparedHTTP{}, err
	}
	if revision < 1 {
		return PreparedHTTP{}, errors.New("invalid upstream revision")
	}
	return PreparedHTTP{Settings: settings, UpstreamRevision: revision, Pipelines: pipelines}, nil
}

// HTTPFactory receives only validated, scoped settings. A factory must not
// open sockets or acquire live resources during preparation.
type HTTPFactory func(flux.Definition, PreparedHTTP) (Instance, error)

func (l *Library) RegisterHTTPProxy(factory HTTPFactory) error {
	return l.registerHTTP(flux.HTTPProxyType, factory)
}
func (l *Library) RegisterAPIRelay(factory HTTPFactory) error {
	return l.registerHTTP(flux.APIRelayType, factory)
}
func (l *Library) registerHTTP(kind string, factory HTTPFactory) error {
	if factory == nil {
		return errors.New("HTTP factory required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.httpResolver == nil {
		return errors.New("HTTP dependency resolver required")
	}
	if l.httpFactories[kind] != nil {
		return errors.New("HTTP factory already registered")
	}
	l.httpFactories[kind] = factory
	c := l.catalog[kind]
	c.Available = true
	l.catalog[kind] = c
	return nil
}
