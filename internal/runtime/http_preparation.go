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

// PrepareHTTP validates configuration without marking either capability
// available. The regular Prepare/DispatchHTTP guards remain unchanged until
// a real HTTP capability is implemented and registered.
func (l *Library) PrepareHTTP(ctx context.Context, d flux.Definition) (PreparedHTTP, error) {
	settings, err := flux.HTTPSettingsFor(d)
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
	return PreparedHTTP{Settings: settings, UpstreamRevision: revision}, nil
}
