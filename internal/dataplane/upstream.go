package dataplane

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

// DoUpstream is the scoped outbound runtime entry point for future Flux
// adapters. A fresh validated snapshot includes actual process management
// and readiness binds. Callers cannot select a different origin. A snapshot
// is not retained between requests; the body is streamed to the caller.
// The route's request context owns cancellation and the caller owns Close.
func (m *Manager) DoUpstream(ctx context.Context, id string, r *http.Request) (*http.Response, error) {
	return m.doUpstream(ctx, r, func() (*http.Client, error) {
		return m.vault.BuildUpstreamClient(m.upstreamContext(ctx, id, "direct", "", 0, 0), id, m.protected, time.Now())
	})
}

// DoFluxUpstream accepts only an origin-form request from a trusted adapter
// holding an admitted HTTP lease. The actual origin comes from the scoped
// transport snapshot, never from a caller or a separately read resource.
func (m *Manager) DoFluxUpstream(ctx context.Context, fluxID string, revision uint64, upstreamID string, r *http.Request) (*http.Response, error) {
	lease, ok := runtime.CoreHTTPLease(ctx)
	route, admitted := runtime.AdmittedRoute(ctx)
	if !ok || !admitted || route.FluxID != fluxID || lease.FluxID != fluxID || lease.Revision != revision || r == nil || !route.MethodAllowed(r.Method) || r.URL == nil || r.URL.Scheme != "" || r.URL.Host != "" || r.Host != "" || r.URL.User != nil || r.URL.Opaque != "" || r.URL.Fragment != "" || r.URL.RawPath != "" || !connectivity.ValidRequestPath(r.URL.Path) || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		m.upstream.attempts.Add(1)
		m.upstream.configRejected.Add(1)
		if r != nil && r.Body != nil {
			r.Body.Close()
		}
		return nil, connectivity.ErrInvalid
	}
	r = r.Clone(ctx)
	return m.doUpstream(ctx, r, func() (*http.Client, error) {
		client, origin, err := m.vault.BuildFluxUpstreamSnapshot(m.upstreamContext(ctx, upstreamID, "proxy", fluxID, revision, 0), fluxID, revision, upstreamID, r.Method, m.protected, time.Now())
		if err != nil {
			return nil, err
		}
		r.URL.Scheme = origin.Scheme
		r.URL.Host = origin.Host
		r.Host = origin.Host
		return client, nil
	})
}

func (m *Manager) doUpstream(ctx context.Context, r *http.Request, build func() (*http.Client, error)) (*http.Response, error) {
	m.upstream.attempts.Add(1)
	if r == nil {
		m.upstream.configRejected.Add(1)
		return nil, connectivity.ErrInvalid
	}
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		m.upstream.configRejected.Add(1)
		if r.Body != nil {
			r.Body.Close()
		}
		return nil, connectivity.ErrConflict
	}
	client, err := build()
	if err != nil {
		m.upstream.configRejected.Add(1)
		if r.Body != nil {
			r.Body.Close()
		}
		return nil, err
	}
	resp, err := client.Do(r.WithContext(ctx))
	if err != nil {
		m.upstream.transportFailed.Add(1)
		client.CloseIdleConnections()
		return nil, err
	}
	m.upstream.responsesOpened.Add(1)
	resp.Body = &upstreamBody{ReadCloser: resp.Body, closeIdle: client.CloseIdleConnections}
	return resp, nil
}

type upstreamBody struct {
	io.ReadCloser
	closeIdle func()
}

func (b *upstreamBody) Close() error { err := b.ReadCloser.Close(); b.closeIdle(); return err }

// UpstreamStatus checks stored configuration only, using the same actual
// management/probe protection supplied to the outbound runtime.
func (m *Manager) UpstreamStatus(ctx context.Context, id string, now time.Time) (store.UpstreamStatus, error) {
	return m.vault.UpstreamTransportStatus(ctx, id, m.protected, now)
}

// DoCDNUpstream accepts only a read-only origin-form request under an admitted
// CDN lease. The selected source is pinned to the actual desired Flux.
func (m *Manager) DoCDNUpstream(ctx context.Context, lease runtime.HTTPLease, pins []store.CDNSourceSnapshot, index int, r *http.Request) (*http.Response, error) {
	actual, ok := runtime.CoreHTTPLease(ctx)
	route, admitted := runtime.AdmittedRoute(ctx)
	if !ok || !admitted || actual != lease || lease.Revision == 0 || route.FluxID != lease.FluxID || route.Action != "read" ||
		r == nil || (r.Method != "GET" && r.Method != "HEAD") || !route.MethodAllowed(r.Method) || r.URL == nil || r.URL.Scheme != "" || r.URL.Host != "" || r.Host != "" || r.URL.User != nil || r.URL.Opaque != "" || r.URL.Fragment != "" || r.URL.RawPath != "" || r.URL.RawQuery != "" ||
		!connectivity.ValidRequestPath(r.URL.Path) || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Body != nil && r.Body != http.NoBody || r.ContentLength != 0 ||
		index < 0 || index >= len(pins) || pins[index].Kind != flux.CDNRemote || !runtime.MatchesCDNObject(ctx, pins[index].Prefix, strings.TrimPrefix(r.URL.Path, "/")) {
		m.upstream.attempts.Add(1)
		m.upstream.configRejected.Add(1)
		if r != nil && r.Body != nil {
			r.Body.Close()
		}
		return nil, connectivity.ErrInvalid
	}
	r = r.Clone(ctx)
	return m.doUpstream(ctx, r, func() (*http.Client, error) {
		client, origin, err := m.vault.BuildCDNUpstreamSnapshot(m.upstreamContext(ctx, pins[index].ID, "cdn", lease.FluxID, lease.Revision, index), lease.FluxID, lease.Revision, pins, index, r.Method, m.protected, time.Now())
		if err != nil {
			return nil, err
		}
		r.URL.Scheme = origin.Scheme
		r.URL.Host = origin.Host
		r.Host = origin.Host
		return client, nil
	})
}
