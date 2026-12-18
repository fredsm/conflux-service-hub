// Package runtime defines execution boundaries without imposing process ownership.
package runtime

import (
	"context"
 "net/http"
	"github.com/fredsm/conflux-service-hub/internal/flux"
)

type Status struct {
	ID string `json:"id"`
	State flux.State `json:"state"`
	Revision uint64 `json:"revision"`
	Detail string `json:"detail,omitempty"`
}

// Executor implementations must serialize lifecycle changes for each Flux.
// A successful Apply must activate a validated configuration, or leave the
// prior active revision intact on failure where recovery succeeds. Failed recovery must be reported explicitly. Context cancellation is bounded.
type Executor interface {
	Apply(context.Context, flux.Definition, uint64) error
	Start(context.Context, string) error
	Stop(context.Context, string) error
	Status(context.Context, string) (Status, error)
}

// ServiceExecutor is the full Core-to-execution boundary, not process
// ownership. Dispatch must reach only an exact running admitted revision.
// Diagnostics and cache operations must not fall back to other revisions.
type ServiceExecutor interface {
 Executor
 Close(context.Context) error
 DispatchHTTP(string,uint64,http.ResponseWriter,*http.Request) bool
 HTTPMetrics(string) HTTPMetricsView
 PurgeCDNCache(string,uint64) bool
}
