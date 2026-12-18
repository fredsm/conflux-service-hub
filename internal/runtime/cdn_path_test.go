package runtime

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"testing"
)

func TestCDNObjectBinding(t *testing.T) {
	ctx := WithAdmittedRoute(context.Background(), connectivity.Route{FluxID: "cdn", PathPrefix: "/maps", Action: "read"})
	ctx = context.WithValue(ctx, leaseKey{}, HTTPLease{FluxID: "cdn", Revision: 1})
	if MatchesCDNObject(ctx, "regional", "regional/a") {
		t.Fatal("unbound path accepted")
	}
	ctx = context.WithValue(ctx, requestPathKey{}, "/maps/a")
	if !MatchesCDNObject(ctx, "regional", "regional/a") {
		t.Fatal("valid mapping rejected")
	}
	for _, name := range []string{"regional/b", "a", "regional/../a", "regional/a/"} {
		if MatchesCDNObject(ctx, "regional", name) {
			t.Fatalf("substitution accepted: %s", name)
		}
	}
	ctx = WithAdmittedRoute(ctx, connectivity.Route{FluxID: "other", PathPrefix: "/maps", Action: "read"})
	if MatchesCDNObject(ctx, "regional", "regional/a") {
		t.Fatal("cross-flux mapping allowed")
	}
}
