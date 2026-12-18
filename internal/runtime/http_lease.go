package runtime

import (
	"context"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

// The service plane sets this only after route and client admission. The
// executor independently supplies the revision lease; neither is derived
// from incoming headers or URL parameters.
type routeKey struct{}
type leaseKey struct{}
type requestPathKey struct{}
type HTTPLease struct {
	FluxID   string
	Revision uint64
}

func WithAdmittedRoute(ctx context.Context, route connectivity.Route) context.Context {
	return context.WithValue(ctx, routeKey{}, route)
}
func AdmittedRoute(ctx context.Context) (connectivity.Route, bool) {
	route, ok := ctx.Value(routeKey{}).(connectivity.Route)
	return route, ok
}
func ActiveHTTPLease(ctx context.Context) (HTTPLease, bool) {
	lease, ok := ctx.Value(leaseKey{}).(HTTPLease)
	return lease, ok
}

// MatchesCDNObject re-derives the mapped object from the path bound by
// DispatchHTTP rather than trusting a downstream adapter's selected path.
func MatchesCDNObject(ctx context.Context, prefix, name string) bool {
	lease, ok := ActiveHTTPLease(ctx)
	route, admitted := AdmittedRoute(ctx)
	requestPath, bound := ctx.Value(requestPathKey{}).(string)
	if !ok || !admitted || !bound || route.FluxID != lease.FluxID || route.Action != "read" {
		return false
	}
	expected, err := (flux.CDNSource{Prefix: prefix}).ObjectPath(route.PathPrefix, requestPath)
	return err == nil && expected == name
}
