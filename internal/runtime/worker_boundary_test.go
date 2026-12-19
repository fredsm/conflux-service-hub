package runtime

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"testing"
)

func TestWorkerExecutionLeaseCannotAuthorizeCoreResources(t *testing.T) {
	lease := HTTPLease{FluxID: "maps", Revision: 1}
	route := connectivity.Route{FluxID: lease.FluxID, PathPrefix: "/maps", Action: "read"}
	ctx := WithAdmittedRoute(context.Background(), route)
	ctx = context.WithValue(ctx, leaseKey{}, lease)
	ctx = context.WithValue(ctx, requestPathKey{}, "/maps/tile")
	ctx = WithFileHTTPAdmission(ctx, FileHTTPAdmission{CredentialKind: "bearer", CredentialID: "test", Recheck: func(context.Context) error { return nil }})
	ctx = WithWorkerHTTPAdmission(ctx, WorkerHTTPAdmission{Lease: lease, Route: route, Method: "GET", Path: "/maps/tile", Recheck: func(context.Context) error { return nil }})
	if _, ok := CoreHTTPLease(ctx); !ok {
		t.Fatal("embedded lease lost")
	}
	if _, ok := AdmittedFileHTTP(ctx); !ok {
		t.Fatal("embedded file admission lost")
	}
	if _, ok := AdmittedWorkerHTTP(ctx, HTTPLease{FluxID: "maps", Revision: 2}, "GET", "/maps/tile"); ok {
		t.Fatal("stale guard admitted")
	}
	if _, ok := AdmittedWorkerHTTP(ctx, lease, "GET", "/maps/tile"); !ok {
		t.Fatal("exact guard lost")
	}
	if _, ok := AdmittedWorkerHTTP(ctx, lease, "GET", "/maps/other"); ok {
		t.Fatal("wrong path admitted")
	}
	if _, ok := AdmittedWorkerHTTP(ctx, lease, "POST", "/maps/tile"); ok {
		t.Fatal("wrong method admitted")
	}
	worker, ok := BindWorkerHTTP(ctx, lease, route, "/maps/tile")
	if !ok {
		t.Fatal("worker lease not created")
	}
	if got, ok := ActiveHTTPLease(worker); !ok || got != lease {
		t.Fatal("worker local execution lease lost", got)
	}
	if _, ok := CoreHTTPLease(worker); ok {
		t.Fatal("Core lease inherited")
	}
	if MatchesCDNObject(worker, "", "tile") {
		t.Fatal("worker cache/object authority")
	}
	if _, ok := AdmittedFileHTTP(worker); ok {
		t.Fatal("worker inherited transfer admission")
	}
	if _, ok := AdmittedWorkerHTTP(worker, lease, "GET", "/maps/tile"); ok {
		t.Fatal("worker inherited Core callback")
	}
}
