package runtime

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

// Instance is a reusable capability's independently owned runtime.
// Start and Stop must be bounded, idempotent and clean up on failure.
// Prepare must not acquire live resources. Stop must leave the instance
// restartable; a failed Stop must preserve its prior running state.
type Instance interface {
	Start(context.Context) error
	Stop(context.Context) error
}

type Factory func(flux.Definition) (Instance, error)

type Library struct {
	mu               sync.RWMutex
	catalog          map[string]flux.Capability
	factories        map[string]Factory
	httpResolver     HTTPDependencyResolver
 tcpPrepare func(context.Context,flux.Definition)error
 tcpFactory func(flux.Definition)(Instance,error)
 udpPrepare func(context.Context,flux.Definition)error
 udpFactory func(flux.Definition)(Instance,error)
 forwardPrepare func(context.Context,flux.Definition)error
 forwardFactory func(flux.Definition)(Instance,error)
	httpFactories    map[string]HTTPFactory
	pipelineResolver PipelineResolver
	cryptoPrepare    CryptoPreparation
	cryptoRun        CryptoRunner
	directFactories  map[string]DirectFactory
	cdnResolver      CDNResolver
	cdnFactory       CDNFactory
	fileResolver FileResolver
	fileFactory FileFactory
	sftpResolver FileResolver
	sftpFactory FileFactory
 davResolver FileResolver
 davFactory FileFactory
}

func NewLibrary() *Library {
	l := &Library{catalog: make(map[string]flux.Capability), factories: make(map[string]Factory), httpFactories: make(map[string]HTTPFactory), directFactories: make(map[string]DirectFactory)}
	for _, c := range flux.Library() {
		l.catalog[c.ID] = c
	}
	return l
}

func (l *Library) Register(c flux.Capability, f Factory) error {
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: c.ID, Name: c.Name, Type: c.ID, Runtime: flux.Embedded}
	if err := d.Validate(); err != nil {
		return err
	}
	if c.Category == "" || f == nil || flux.IsHTTPType(c.ID) || flux.IsDirectType(c.ID) || flux.IsFileServiceType(c.ID) || flux.IsNetworkType(c.ID) {
		return fmt.Errorf("invalid capability registration")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.factories[c.ID]; ok || c.ID == flux.CDNType && l.cdnFactory != nil {
		return fmt.Errorf("capability already registered: %s", c.ID)
	}
	c.Available = true
	l.catalog[c.ID] = c
	l.factories[c.ID] = f
	return nil
}

func (l *Library) Catalog() []flux.Capability {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]flux.Capability, 0, len(l.catalog))
	for _, c := range l.catalog {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (l *Library) Prepare(d flux.Definition) (Instance, error) {
	return l.PrepareContext(context.Background(), d)
}

func (l *Library) PrepareContext(ctx context.Context, d flux.Definition) (Instance, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	if d.Runtime != flux.Embedded {
		return nil, fmt.Errorf("%w: runtime not implemented: %s", flux.ErrPlacement,d.Runtime)
	}
	if flux.IsNetworkType(d.Type){
  l.mu.RLock();prepare,factory:=l.tcpPrepare,l.tcpFactory;if d.Type==flux.UDPProxyType{prepare,factory=l.udpPrepare,l.udpFactory};if d.Type==flux.HTTPForwardProxyType{prepare,factory=l.forwardPrepare,l.forwardFactory};l.mu.RUnlock()
  if factory==nil||prepare==nil{
   if !d.Enabled {if _,err:=flux.NetworkSettingsFor(d);err==nil{return stoppedNetwork{},nil}}
   return nil,flux.ErrNetworkUnavailable
  }
  if err:=prepare(ctx,d);err!=nil{return nil,err}
  return factory(d)
 }
 if flux.IsFileServiceType(d.Type) {
		
		l.mu.RLock();factory:=l.fileFactory;if d.Type==flux.SFTPType{factory=l.sftpFactory};if d.Type==flux.WebDAVType{factory=l.davFactory};l.mu.RUnlock()
		if factory==nil{return nil,fmt.Errorf("capability unavailable: %s",d.Type)}
		p,err:=l.PrepareFile(ctx,d);if err!=nil{return nil,err}
		i,err:=factory(d,p);if i==nil&&err==nil{return nil,fmt.Errorf("factory returned nil")};return i,err
	}
	if flux.IsHTTPType(d.Type) {
		l.mu.RLock()
		factory := l.httpFactories[d.Type]
		l.mu.RUnlock()
		if factory == nil {
			return nil, fmt.Errorf("capability unavailable: %s", d.Type)
		}
		var p PreparedHTTP
		var err error
		if d.Enabled {
			p, err = l.PrepareHTTP(ctx, d)
		} else {
			p.Settings, err = flux.HTTPSettingsFor(d)
			if err == nil {
				p.Pipelines, err = l.preparePipelines(ctx, d)
			}
		}
		if err != nil {
			return nil, err
		}
		i, err := factory(d, p)
		if i == nil && err == nil {
			return nil, fmt.Errorf("factory returned nil")
		}
		return i, err
	}
	if flux.IsDirectType(d.Type) {
		l.mu.RLock()
		factory := l.directFactories[d.Type]
		l.mu.RUnlock()
		if factory == nil {
			return nil, fmt.Errorf("capability unavailable: %s", d.Type)
		}
		p, err := l.prepareDirect(ctx, d)
		if err != nil {
			return nil, err
		}
		instance, err := factory(d, p)
		if instance == nil && err == nil {
			return nil, fmt.Errorf("factory returned nil")
		}
		return instance, err
	}
	if d.Type == flux.CDNType {
		l.mu.RLock()
		factory := l.cdnFactory
		l.mu.RUnlock()
		if factory != nil {
			var p PreparedCDN
			var err error
			if d.Enabled {
				p, err = l.PrepareCDN(ctx, d)
			} else {
				p.Settings, err = flux.CDNSettingsFor(d)
				if err == nil && !p.Settings.DeliveryEnabled() {
					err = flux.ErrCDNSettings
				}
				// Disabled real instances acquire no scoped reader; draft validation
				// separately checks dependencies.
			}
			if err != nil {
				return nil, err
			}
			return factory(d, p)
		}
	}
	// Fail closed until dependency and policy registries exist.
	if len(d.SecretRefs) > 0 || len(d.ResourceRefs) > 0 || d.PolicyRef != "" || d.RequestPipeline != "" || d.ResponsePipeline != "" {
		return nil, fmt.Errorf("dependency resolution not implemented")
	}
	l.mu.RLock()
	f := l.factories[d.Type]
	l.mu.RUnlock()
	if f == nil {
		return nil, fmt.Errorf("capability unavailable: %s", d.Type)
	}
	i, err := f(d)
	if err == nil && i == nil {
		return nil, fmt.Errorf("factory returned nil")
	}
	return i, err
}
