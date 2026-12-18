package runtime

import (
	"context"
	"errors"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/processing"
)

type PipelineResolver func(context.Context, string, uint64) (*processing.Plan, error)
type PreparedPipelines struct {
	Request          *processing.Plan
	Response         *processing.Plan
	RequestDirection processing.Direction
}

func (l *Library) RegisterPipelinePreparation(r PipelineResolver) error {
	if r == nil {
		return errors.New("pipeline resolver required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pipelineResolver != nil {
		return errors.New("pipeline resolver already registered")
	}
	l.pipelineResolver = r
	return nil
}
func (l *Library) preparePipelines(ctx context.Context, d flux.Definition) (PreparedPipelines, error) {
	p := PreparedPipelines{RequestDirection: processing.Request}
	if !flux.PinnedPipelines(d) {
		return p, processing.ErrDefinition
	}
	if d.RequestPipeline == "" && d.ResponsePipeline == "" {
		return p, nil
	}
	l.mu.RLock()
	resolve := l.pipelineResolver
	l.mu.RUnlock()
	if resolve == nil {
		return p, processing.ErrDefinition
	}
	if d.RequestPipeline != "" {
		plan, err := resolve(ctx, d.RequestPipeline, d.RequestPipelineRevision)
		if err != nil {
			return p, err
		}
		if plan == nil || plan.ID() != d.RequestPipeline {
			return p, processing.ErrDefinition
		}
		if flux.IsDirectType(d.Type) && plan.Allows(processing.Direct) {
			p.RequestDirection = processing.Direct
		}
		if !plan.Allows(p.RequestDirection) {
			return p, processing.ErrDefinition
		}
		p.Request = plan
	}
	if d.ResponsePipeline != "" {
		plan, err := resolve(ctx, d.ResponsePipeline, d.ResponsePipelineRevision)
		if err != nil {
			return p, err
		}
		if plan == nil || plan.ID() != d.ResponsePipeline || !plan.Allows(processing.Response) {
			return p, processing.ErrDefinition
		}
		p.Response = plan
	}
	return p, nil
}

type PreparedDirect struct {
	Settings  flux.DirectSettings
	Pipelines PreparedPipelines
}
type DirectFactory func(flux.Definition, PreparedDirect) (Instance, error)

func (l *Library) RegisterDirect(kind string, f DirectFactory) error {
	if !flux.IsDirectType(kind) || f == nil {
		return errors.New("invalid direct factory")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pipelineResolver == nil || l.directFactories[kind] != nil {
		return errors.New("direct factory unavailable or already registered")
	}
	l.directFactories[kind] = f
	c := l.catalog[kind]
	c.Available = true
	l.catalog[kind] = c
	return nil
}
func (l *Library) prepareDirect(ctx context.Context, d flux.Definition) (PreparedDirect, error) {
	s, err := flux.DirectSettingsFor(d)
	if err != nil {
		return PreparedDirect{}, err
	}
	p, err := l.preparePipelines(ctx, d)
	if err != nil {
		return PreparedDirect{}, err
	}
	format := s.StaticFormat
	if p.Request != nil {
		format = p.Request.OutputFormat()
	}
	if p.Response != nil && p.Response.Format() != format {
		return PreparedDirect{}, processing.ErrDefinition
	}
	return PreparedDirect{Settings: s, Pipelines: p}, nil
}
