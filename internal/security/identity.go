// Package security defines management trust boundaries. Authentication is
// supplied by management or future service adapters; unspecified identities
// and permissions deny.
package security

import "context"

type Kind string

const (
	Human Kind = "human"
	Client Kind = "client"
	Flux Kind = "flux"
	Internal Kind = "internal"
)

type Principal struct {
	Kind Kind
	ID string
}

func (p Principal) Valid() bool {
	return p.ID != "" && (p.Kind == Human || p.Kind == Client || p.Kind == Flux || p.Kind == Internal)
}

type Permission string

const (
	SystemRead Permission = "management.system.read"
	LibraryRead Permission = "management.library.read"
	FluxRead Permission = "management.flux.read"
	EventsRead Permission = "management.events.read"
)

type Authorizer interface {
	Allow(context.Context, Principal, Permission) bool
}

type principalKey struct{}

func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok && p.Valid()
}
