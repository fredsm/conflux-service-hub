package runtime

import (
	"context"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

// The service plane sets this only after route and client admission. The
// executor independently supplies the revision lease; neither is derived
// from incoming headers or URL parameters.
type routeKey struct{}
type leaseKey struct{}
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
