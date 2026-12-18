package runtime

import (
	"context"
	"errors"
	"net/http"

	"github.com/fredsm/conflux-service-hub/internal/cdncache"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/storage"
)

// PreparedCDN owns only a scoped read capability. Open must recheck the
// actual lease and storage revision before acquiring a descriptor.
type CDNOpen func(context.Context, HTTPLease, string) (storage.Object, error)
type PreparedCDN struct {
	Settings        flux.CDNSettings
	StorageRevision int64
	Sources         []PreparedCDNSource
	Check           func(context.Context, HTTPLease) error
	CachePolicy     *connectivity.CachePolicy
	CacheRevision   int64
	CacheRoot       string
	CacheBudget     *cdncache.Budget
}
type PreparedCDNSource struct {
	ID        string
	Revision  int64
	Open      CDNOpen
	Fetch     func(context.Context, HTTPLease, *http.Request) (*http.Response, error)
	Cacheable bool
}
type CDNResolver func(context.Context, flux.Definition) (PreparedCDN, error)
type CDNFactory func(flux.Definition, PreparedCDN) (Instance, error)

func (l *Library) RegisterCDN(resolver CDNResolver, factory CDNFactory) error {
	if resolver == nil || factory == nil {
		return errors.New("CDN resolver and factory required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cdnFactory != nil || l.factories[flux.CDNType] != nil {
		return errors.New("CDN already registered")
	}
	l.cdnResolver = resolver
	l.cdnFactory = factory
	c := l.catalog[flux.CDNType]
	c.Available = true
	l.catalog[flux.CDNType] = c
	return nil
}
func (l *Library) PrepareCDN(ctx context.Context, d flux.Definition) (PreparedCDN, error) {
	s, err := flux.CDNSettingsFor(d)
	if err != nil {
		return PreparedCDN{}, err
	}
	if !s.DeliveryEnabled() {
		return PreparedCDN{}, flux.ErrCDNSettings
	}
	l.mu.RLock()
	resolver := l.cdnResolver
	l.mu.RUnlock()
	if resolver == nil {
		return PreparedCDN{}, errors.New("CDN preparation unavailable")
	}
	p, err := resolver(ctx, d)
	if err != nil {
		return PreparedCDN{}, err
	}
	if p.Check == nil || len(p.Sources) != len(s.Sources) {
		return PreparedCDN{}, errors.New("CDN dependency unavailable")
	}
	if s.CachePolicyID != "" {
		if p.CachePolicy == nil || !p.CachePolicy.Valid() || p.CachePolicy.CacheRanges || p.CacheRevision < 1 || p.CacheBudget == nil {
			return PreparedCDN{}, errors.New("CDN cache dependency unavailable")
		}
	} else if p.CachePolicy != nil {
		return PreparedCDN{}, errors.New("unexpected CDN cache dependency")
	}
	for i, src := range p.Sources {
		if src.ID != s.Sources[i].ResourceID || src.Revision < 1 ||
			s.Sources[i].Kind == flux.CDNRemote && (src.Fetch == nil || src.Open != nil) ||
			s.Sources[i].Kind != flux.CDNRemote && (src.Open == nil || src.Fetch != nil) {
			return PreparedCDN{}, errors.New("CDN dependency unavailable")
		}
	}
	p.Settings = s
	return p, nil
}
