// Package runtime defines execution boundaries without imposing process ownership.
package runtime

import (
	"context"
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
