package runtime

import (
	"context"
	"errors"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/processing"
)

type PipelineResolver func(context.Context, string, uint64) (*processing.Plan, error)
type CryptoPreparation func(context.Context, flux.Definition) error
type CryptoRunner func(context.Context, string, uint64, processing.Direction, string, uint64, string, []byte, int) ([]byte, error)
type PreparedPipelines struct {
	Request          *processing.Plan
	Response         *processing.Plan
	RequestDirection processing.Direction
	crypto           CryptoRunner
	fluxID           string
	requestRevision  uint64
	responseRevision uint64
}

func (l *Library) RegisterCryptoPreparation(prepare CryptoPreparation, run CryptoRunner) error {
	if prepare == nil || run == nil {
		return processing.ErrDefinition
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cryptoPrepare != nil {
		return processing.ErrDefinition
	}
	l.cryptoPrepare, l.cryptoRun = prepare, run
	return nil
}

func (p PreparedPipelines) Execute(ctx context.Context, e *processing.Engine, plan *processing.Plan, dir processing.Direction, input []byte) ([]byte, error) {
	if len(plan.CryptoUses()) == 0 {
		return e.Execute(ctx, plan, dir, input)
	}
	lease, ok := ActiveHTTPLease(ctx)
	if !ok || lease.FluxID != p.fluxID || lease.Revision == 0 || p.crypto == nil {
		return nil, processing.ErrDefinition
	}
	rev := p.requestRevision
	if dir == processing.Response {
		if plan != p.Response {
			return nil, processing.ErrDefinition
		}
		rev = p.responseRevision
	} else if plan != p.Request || dir != p.RequestDirection {
		return nil, processing.ErrDefinition
	}
	return e.ExecuteScoped(ctx, plan, dir, input, func(c context.Context, step string, data []byte, limit int) ([]byte, error) {
		return p.crypto(c, lease.FluxID, lease.Revision, dir, plan.ID(), rev, step, data, limit)
	})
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
	prepare, run := l.cryptoPrepare, l.cryptoRun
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
	if err := flux.ValidatePipelineSecrets(d, p.Request, p.Response); err != nil {
		return p, err
	}
	if len(p.Request.CryptoUses())+len(p.Response.CryptoUses()) > 0 {
		if prepare == nil || run == nil {
			return p, processing.ErrDefinition
		}
		if d.Enabled {
			if err := prepare(ctx, d); err != nil {
				return p, err
			}
		}
		p.crypto, p.fluxID, p.requestRevision, p.responseRevision = run, d.ID, d.RequestPipelineRevision, d.ResponsePipelineRevision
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
