package runtime

import (
	"context"
	"strings"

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

// FileHTTPAdmission is attached only by the trusted service plane after
// successful credential and route admission. Recheck must repeat admission
// against live route, listener, TLS and credential policy.
type FileHTTPAdmission struct {
	CredentialKind, CredentialID string
	Recheck                      func(context.Context) error
	RecheckPath                  func(context.Context, string) error
}
type fileAdmissionKey struct{}

func WithFileHTTPAdmission(ctx context.Context, a FileHTTPAdmission) context.Context {
	return context.WithValue(ctx, fileAdmissionKey{}, a)
}
func AdmittedFileHTTP(ctx context.Context) (FileHTTPAdmission, bool) {
	a, ok := ctx.Value(fileAdmissionKey{}).(FileHTTPAdmission)
	return a, ok && a.CredentialID != "" && a.Recheck != nil && (a.CredentialKind == "bearer" || a.CredentialKind == "mtls")
}
func BoundHTTPPath(ctx context.Context) (string, bool) {
	p, ok := ctx.Value(requestPathKey{}).(string)
	return p, ok && p != ""
}

// BindWorkerHTTP is used only inside the authenticated worker request adapter
// after checking the immutable assignment and exact trusted route envelope.
// It carries no principal, TLS state, Vault grant, or storage authority.
func BindWorkerHTTP(ctx context.Context, lease HTTPLease, route connectivity.Route, path string) (context.Context, bool) {
	if lease.FluxID == "" || lease.Revision == 0 || route.FluxID != lease.FluxID || !connectivity.ValidRequestPath(path) || connectivity.ReservedServicePath(path) || !connectivity.ValidRequestPath(route.PathPrefix) {
		return ctx, false
	}
	if route.PathPrefix != "/" && path != route.PathPrefix && !strings.HasPrefix(path, route.PathPrefix+"/") {
		return ctx, false
	}
	ctx = WithAdmittedRoute(ctx, route)
	ctx = context.WithValue(ctx, leaseKey{}, lease)
	return context.WithValue(ctx, requestPathKey{}, path), true
}
