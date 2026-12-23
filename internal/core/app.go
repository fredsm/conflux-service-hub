// Package core owns process-level component initialization and shutdown.
package core

import (
	"context"
 "errors"
	"github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"time"
 "github.com/fredsm/conflux-service-hub/internal/reliability"

	"github.com/fredsm/conflux-service-hub/internal/cdncache"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/dataplane"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/httpflux"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/sftpflux"
	"github.com/fredsm/conflux-service-hub/internal/storage"
 "github.com/fredsm/conflux-service-hub/internal/tcpflux"
 "github.com/fredsm/conflux-service-hub/internal/udpflux"
 "github.com/fredsm/conflux-service-hub/internal/forwardflux"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/transfer"
	"github.com/fredsm/conflux-service-hub/internal/vault"
	"github.com/fredsm/conflux-service-hub/internal/workeripc"
	"github.com/fredsm/conflux-service-hub/internal/workerproc"
)

type App struct {
	Store            *store.Store
	Vault            *store.Vault
	Library          *runtime.Library
	Orchestrator     *orchestrator.Manager
	Plane            *dataplane.Manager
	Processing       *processing.Engine
	CheckStorage     func(context.Context, string) (storage.Status, error)
	Transfers        *transfer.Manager
 SoftwareAcquisition *store.AcquisitionManager
	Workers          *workeripc.Broker
	workerMu         sync.Mutex
 closeMu sync.Mutex
 closed bool
 closeErr error
 recoveryCancel context.CancelFunc
 recoveryDone chan struct{}
	workerSupervisor *workerproc.Supervisor
	workersClosed    bool
	workerCancel     context.CancelFunc
	workerDone       chan struct{}
	stopTransfers    context.CancelFunc
	transferDone     chan struct{}
}

func Open(ctx context.Context, databasePath string) (*App, error) {
	return OpenWithVault(ctx, databasePath, vault.DefaultKeyDir(databasePath))
}

func OpenWithVault(ctx context.Context, databasePath, keyDir string) (*App, error) {
	return OpenWithVaultAndProtected(ctx, databasePath, keyDir, nil)
}

func OpenWithVaultAndProtected(ctx context.Context, databasePath, keyDir string, protected []netip.AddrPort) (*App, error) {
	return OpenWithStorageRoots(ctx, databasePath, keyDir, protected, nil, nil)
}

// OpenWithStorageRoots accepts only deployment-provisioned exact roots.
// Managed resource registration cannot grant filesystem access.
func OpenWithStorageRoots(ctx context.Context, databasePath, keyDir string, protected []netip.AddrPort, approved, extraProtected []string) (*App, error) {
	return OpenWithFileServices(ctx, databasePath, keyDir, protected, approved, extraProtected, false, nil)
}

// OpenWithFileServices is a deployment-only opt-in. Existing read-only
// constructors and services do not acquire a spool or write capability.
func OpenWithFileServices(ctx context.Context, databasePath, keyDir string, protected []netip.AddrPort, approved, extraProtected []string, enabled bool, writable []string) (*App, error) {
	return OpenWithSFTP(ctx, databasePath, keyDir, protected, approved, extraProtected, enabled, writable, nil)
}

// SFTP binds are explicit deployment reservations, never provided solely by
// a management draft. Shared file services must be enabled.
func OpenWithSFTP(ctx context.Context, databasePath, keyDir string, protected []netip.AddrPort, approved, extraProtected []string, enabled bool, writable []string, sftpBinds []netip.AddrPort) (*App, error) {
	return OpenWithTCP(ctx,databasePath,keyDir,protected,approved,extraProtected,enabled,writable,sftpBinds,nil)
}
func OpenWithTCP(ctx context.Context,databasePath,keyDir string,protected []netip.AddrPort,approved,extraProtected []string,enabled bool,writable []string,sftpBinds,tcpBinds []netip.AddrPort)(*App,error){
 return OpenWithNetwork(ctx,databasePath,keyDir,protected,approved,extraProtected,enabled,writable,sftpBinds,tcpBinds,nil)
}
func OpenWithNetwork(ctx context.Context,databasePath,keyDir string,protected []netip.AddrPort,approved,extraProtected []string,enabled bool,writable []string,sftpBinds,tcpBinds,udpBinds []netip.AddrPort)(*App,error){
 return OpenWithForwardProxy(ctx,databasePath,keyDir,protected,approved,extraProtected,enabled,writable,sftpBinds,tcpBinds,udpBinds,nil)
}
func OpenWithForwardProxy(ctx context.Context,databasePath,keyDir string,protected []netip.AddrPort,approved,extraProtected []string,enabled bool,writable []string,sftpBinds,tcpBinds,udpBinds,forwardBinds []netip.AddrPort)(*App,error){
 return OpenWithForwardProxyMode(ctx,databasePath,keyDir,protected,approved,extraProtected,enabled,writable,sftpBinds,tcpBinds,udpBinds,forwardBinds,false)
}
func OpenWithForwardProxyMode(ctx context.Context,databasePath,keyDir string,protected []netip.AddrPort,approved,extraProtected []string,enabled bool,writable []string,sftpBinds,tcpBinds,udpBinds,forwardBinds []netip.AddrPort,requireInitialized bool)(*App,error){
 if !enabled && (len(writable) > 0 || len(sftpBinds) > 0) || len(sftpBinds) > 16 {
		return nil, storage.ErrDenied
	}
	approved = append([]string(nil), approved...)
	excluded := append([]string(nil), extraProtected...)
	for _, p := range []string{filepath.Dir(databasePath), keyDir} {
		absolute, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		excluded = append(excluded, absolute)
	}
	storageService, err := storage.NewServiceWithWritableRoots(approved, writable, excluded)
	if err != nil {
		return nil, err
	}
	openStore:=store.Open
 if requireInitialized {openStore=store.OpenExisting}
 s, err := openStore(ctx, databasePath)
	if err != nil {
		return nil, err
	}
	v, err := store.OpenVault(ctx, s, vault.NewKeyring(keyDir), time.Now())
	if err != nil {
		s.Close()
		return nil, err
	}
	l := runtime.NewLibrary()
	binds := append([]netip.AddrPort(nil), protected...)
	if len(binds) == 0 {
		binds = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:8443"), netip.MustParseAddrPort("127.0.0.1:8444")}
	}
	approvedSFTP := map[string]bool{}
	for _, addr := range sftpBinds {
		if !addr.IsValid() || addr.Port() < 1024 || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() || addr.Addr().Zone() != "" || addr.Addr().Is4In6() {
			s.Close()
			return nil, storage.ErrDenied
		}
		for _, other := range binds {
			if connectivity.BindConflict(connectivity.Listener{Address: addr.String()}, connectivity.Listener{Address: other.String()}) {
				s.Close()
				return nil, storage.ErrConflict
			}
		}
		binds = append(binds, addr)
		approvedSFTP[addr.String()] = true
	}
	// Never silently displace a preexisting HTTP(S) listener.
	if len(sftpBinds) > 0 {
		after := ""
		for {
			rows, e := s.ListConnectivity(ctx, after, 100)
			if e != nil {
				s.Close()
				return nil, e
			}
			if len(rows) == 0 {
				break
			}
			for _, row := range rows {
				if row.Definition.Listener != nil {
					for _, addr := range sftpBinds {
						if connectivity.BindConflict(*row.Definition.Listener, connectivity.Listener{Address: addr.String()}) {
							s.Close()
							return nil, storage.ErrConflict
						}
					}
				}
				after = row.Definition.ID
			}
		}
	}
	if err = l.RegisterHTTPPreparation(func(ctx context.Context, d flux.Definition) (int64, error) {
		return v.PrepareHTTPDependencies(ctx, d, binds, time.Now())
	}); err != nil {
		s.Close()
		return nil, err
	}
	engine, err := processing.NewEngine(processing.DefaultMemoryBudget)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	if err = l.RegisterPipelinePreparation(func(ctx context.Context, id string, revision uint64) (*processing.Plan, error) {
		r, err := s.PipelineRevision(ctx, id, revision)
		if err != nil {
			return nil, err
		}
		return processing.Compile(r.Definition)
	}); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err = l.RegisterCryptoPreparation(v.PreparePipelineCrypto, v.RunPipelineCrypto); err != nil {
		_ = s.Close()
		return nil, err
	}
	m := orchestrator.New(s, l)
	plane, err := dataplane.New(v, m, m.Events, binds)
	if err != nil {
		s.Close()
		return nil, err
	}
	if err = l.RegisterHTTPProxy(func(d flux.Definition, p runtime.PreparedHTTP) (runtime.Instance, error) {
		return httpflux.NewPreparedProxy(d.ID, p, plane.DoFluxUpstream, engine, false)
	}); err != nil {
		s.Close()
		return nil, err
	}
	if err = l.RegisterAPIRelay(func(d flux.Definition, p runtime.PreparedHTTP) (runtime.Instance, error) {
		return httpflux.NewPreparedProxy(d.ID, p, plane.DoFluxUpstream, engine, true)
	}); err != nil {
		s.Close()
		return nil, err
	}
	for _, kind := range []string{flux.DirectHandlerType, flux.TransformType} {
		if err = l.RegisterDirect(kind, func(d flux.Definition, p runtime.PreparedDirect) (runtime.Instance, error) {
			return httpflux.NewDirect(d.ID, p, engine)
		}); err != nil {
			_ = plane.Close(ctx)
			_ = s.Close()
			return nil, err
		}
	}
	cacheBudget := &cdncache.Budget{}
	if err = l.RegisterCDN(func(ctx context.Context, d flux.Definition) (runtime.PreparedCDN, error) {
		pins, err := v.PrepareCDNSources(ctx, d, binds, time.Now())
		if err != nil {
			return runtime.PreparedCDN{}, err
		}
		check := func(ctx context.Context, lease runtime.HTTPLease) error {
			actual, ok := runtime.CoreHTTPLease(ctx)
			if !ok || actual != lease || lease.FluxID != d.ID || lease.Revision == 0 {
				return storage.ErrDenied
			}
			if err := s.CheckCDNSources(ctx, d.ID, lease.Revision, pins, time.Now()); err != nil {
				return storage.ErrUnavailable
			}
			return nil
		}
		p := runtime.PreparedCDN{Check: check}
		for i, pin := range pins {
			if pin.Kind == connectivity.CachePolicyKind {
				policy := pin.CachePolicy
				p.CachePolicy = &policy
				p.CacheRevision = pin.Revision
				p.CacheRoot = filepath.Dir(databasePath)
				p.CacheBudget = cacheBudget
				continue
			}
			src := runtime.PreparedCDNSource{ID: pin.ID, Revision: pin.Revision, Cacheable: pin.Cacheable}
			if pin.Kind == flux.CDNRemote {
				index := i
				src.Fetch = func(ctx context.Context, lease runtime.HTTPLease, r *http.Request) (*http.Response, error) {
					return plane.DoCDNUpstream(ctx, lease, pins, index, r)
				}
			} else {
				scope, err := storageService.PrepareRead(storage.Resource{ID: pin.ID, Revision: pin.Revision, Definition: pin.Storage}, pin.Prefix, func(ctx context.Context, name string) error {
					lease, ok := runtime.CoreHTTPLease(ctx)
					if !ok || !runtime.MatchesCDNObject(ctx, pin.Prefix, name) {
						return storage.ErrDenied
					}
					return check(ctx, lease)
				})
				if err != nil {
					return p, err
				}
				src.Open = func(ctx context.Context, lease runtime.HTTPLease, name string) (storage.Object, error) {
					actual, ok := runtime.CoreHTTPLease(ctx)
					if !ok || actual != lease {
						return nil, storage.ErrDenied
					}
					return scope.Open(ctx, name)
				}
				if len(pins) == 1 || len(pins) == 2 && pins[1].Kind == connectivity.CachePolicyKind {
					p.StorageRevision = pin.Revision
				}
			}
			p.Sources = append(p.Sources, src)
		}
		return p, nil
	}, func(d flux.Definition, p runtime.PreparedCDN) (runtime.Instance, error) {
		return httpflux.NewCDN(d.ID, p)
	}); err != nil {
		_ = plane.Close(ctx)
		_ = s.Close()
		return nil, err
	}
	checkStorage := func(ctx context.Context, id string) (storage.Status, error) {
		rec, err := s.Connectivity(ctx, id)
		if err != nil {
			return storage.Status{}, err
		}
		if rec.Definition.Storage == nil {
			return storage.Status{}, connectivity.ErrInvalid
		}
		return storageService.Probe(ctx, storage.Resource{ID: id, Revision: rec.Revision, Definition: *rec.Definition.Storage}), nil
	}
	a := &App{Store: s, Vault: v, Library: l, Orchestrator: m, Plane: plane, Processing: engine, CheckStorage: checkStorage, Workers: workeripc.NewBroker(s.WorkerSnapshot)}
	if enabled {
		if len(approved) == 0 {
			_ = a.Close()
			return nil, storage.ErrDenied
		}
		tr, e := transfer.NewWithPublicationHook(ctx, s, storageService, filepath.Join(filepath.Dir(databasePath), "file-transfers"), cacheBudget.InvalidateLocal)
		if e != nil {
			_ = a.Close()
			return nil, e
		}
		a.Transfers = tr
		resolveFiles := func(ctx context.Context, d flux.Definition) (runtime.FilePins, error) {
			settings, e := flux.FileSettingsFor(d)
			if e != nil {
				return runtime.FilePins{}, e
			}
			if slices.Contains(settings.Operations, connectivity.FileCopy) {
				return runtime.FilePins{}, storage.ErrUnsupported
			}
			pins, e := s.ValidateFileConfiguration(ctx, d)
			if e != nil {
				return runtime.FilePins{}, e
			}
			root, e := s.Connectivity(ctx, pins.StorageID)
			if e != nil {
				return runtime.FilePins{}, e
			}
			share, e := s.Connectivity(ctx, pins.ShareID)
			if e != nil {
				return runtime.FilePins{}, e
			}
			if root.Revision != pins.StorageRevision || share.Revision != pins.ShareRevision || root.Definition.Storage == nil || share.Definition.FileShare == nil {
				return runtime.FilePins{}, storage.ErrConflict
			}
			e = storageService.ValidateFilePreparation(storage.Resource{ID: root.Definition.ID, Revision: root.Revision, Definition: *root.Definition.Storage}, storage.ShareResource{ID: share.Definition.ID, Revision: share.Revision, Definition: *share.Definition.FileShare})
			if e != nil {
				return runtime.FilePins{}, e
			}
			return runtime.FilePins{ShareID: pins.ShareID, ShareRevision: pins.ShareRevision, StorageID: pins.StorageID, StorageRevision: pins.StorageRevision}, nil
		}
		e = l.RegisterFile(resolveFiles, func(d flux.Definition, p runtime.PreparedFile) (runtime.Instance, error) {
			return httpflux.NewFileService(d.ID, p, tr)
		})
		if e != nil {
			_ = a.Close()
			return nil, e
		}
		s.EnableHTTPSFileServices()
		e = l.RegisterWebDAV(resolveFiles, func(d flux.Definition, p runtime.PreparedFile) (runtime.Instance, error) {
			return httpflux.NewWebDAV(d.ID, p, tr)
		})
		if e != nil {
			_ = a.Close()
			return nil, e
		}
		s.EnableWebDAVFileServices()
		if len(approvedSFTP) > 0 {
			e = l.RegisterSFTP(func(ctx context.Context, d flux.Definition) (runtime.FilePins, error) {
				settings, e := flux.FileSettingsFor(d)
				if e != nil || !approvedSFTP[settings.Bind] {
					return runtime.FilePins{}, storage.ErrDenied
				}
				return resolveFiles(ctx, d)
			}, func(d flux.Definition, p runtime.PreparedFile) (runtime.Instance, error) {
				return sftpflux.New(d.ID, p, s, v, tr)
			})
			if e != nil {
				_ = a.Close()
				return nil, e
			}
			s.EnableSFTPFileServices()
		}
		sweepCtx, stop := context.WithCancel(context.Background())
		a.stopTransfers = stop
		a.transferDone = make(chan struct{})
		go func() {
			defer close(a.transferDone)
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-sweepCtx.Done():
					return
				case <-ticker.C:
					call, cancel := context.WithTimeout(sweepCtx, 30*time.Second)
					e := tr.Sweep(call)
					cancel()
					if e != nil && sweepCtx.Err() == nil {
						diagnostics.LogLifecycle("core","transfer.cleanup",false)
					}
				}
			}
		}()
	}
	if len(tcpBinds)>0{
  if err=s.EnableTCPProxy(ctx,tcpBinds,binds);err!=nil{_ = a.Close();return nil,err}
  if err=l.RegisterTCPProxy(v.PrepareTCPConfiguration,func(d flux.Definition)(runtime.Instance,error){return tcpflux.New(d)});err!=nil{_ = a.Close();return nil,err}
 }
 if len(udpBinds)>0{
  if err=s.EnableUDPProxy(ctx,udpBinds,binds);err!=nil{_ = a.Close();return nil,err}
  if err=l.RegisterUDPProxy(v.PrepareUDPConfiguration,func(d flux.Definition)(runtime.Instance,error){return udpflux.New(d)});err!=nil{_ = a.Close();return nil,err}
 }
 if len(forwardBinds)>0{
  if err=s.EnableForwardProxy(ctx,forwardBinds,binds);err!=nil{_ = a.Close();return nil,err}
  if err=l.RegisterForwardProxy(v.PrepareForwardConfiguration,func(d flux.Definition)(runtime.Instance,error){return forwardflux.New(d)});err!=nil{_ = a.Close();return nil,err}
 }
 if err := m.Restore(ctx); err != nil {
		_ = a.Close()
		return nil, err
	}
	return a, nil
}

func (a *App) Health(ctx context.Context) error {
	if err := a.Store.Health(ctx); err != nil {
		return err
	}
	_, err := a.Vault.Status(ctx)
	return err
}

// OpenWorkerSupervisor is a deployment-owned opt-in; default startup
// never calls it; management cannot choose an executable or socket path.
func (a *App) OpenWorkerSupervisor(ctx context.Context, path string) (*workerproc.Supervisor, error) {
 if err:=reliability.Lock(ctx,&a.workerMu);err!=nil{return nil,err}
	defer a.workerMu.Unlock()
	if a.workersClosed || a.workerSupervisor != nil {
		return nil, workerproc.ErrConflict
	}
	s, e := workerproc.Open(ctx, path, a.Workers)
	if e != nil {
		return nil, e
	}
	if e = a.Orchestrator.AttachWorkers(s); e != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Close(cleanup)
		return nil, e
	}
	a.workerSupervisor = s
	life, stop := context.WithCancel(context.Background())
	a.workerCancel = stop
	a.workerDone = make(chan struct{})
	go func() {
		defer close(a.workerDone)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			call, cancel := context.WithTimeout(life, 15*time.Second)
			_ = a.Orchestrator.ReconcileWorkers(call)
			cancel()
			select {
			case <-life.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return s, nil
}

// EnableIndependentIngress is a trusted deployment opt-in; no daemon default,
// management endpoint, TLS identity, or listener configuration is changed.
func (a *App) EnableIndependentIngress() error { return a.Plane.EnableIndependentIngress() }

// StartRecovery starts one low-frequency supervisor for failed embedded
// activations. Only the daemon opts in; no work is done without failures.
func(a *App) StartRecovery(ctx context.Context,checkpoint ...time.Duration)error{
 var interval time.Duration
 if len(checkpoint)>1{return errors.New("invalid maintenance interval")};if len(checkpoint)==1{interval=checkpoint[0]}
 if interval!=0&&(interval<5*time.Minute||interval>24*time.Hour){return errors.New("invalid maintenance interval")}
 if err:=reliability.Lock(ctx,&a.workerMu);err!=nil{return err}
 defer a.workerMu.Unlock()
 if a.workersClosed||a.recoveryCancel!=nil{return workerproc.ErrConflict}
 life,stop:=context.WithCancel(context.Background())
 a.recoveryCancel=stop;a.recoveryDone=make(chan struct{})
 go func(){
  defer close(a.recoveryDone)
  ticker:=time.NewTicker(5*time.Second);defer ticker.Stop()
  next:=time.Now().Add(interval)
  for{select{
  case <-life.Done():return
  case <-ticker.C:
   call,cancel:=context.WithTimeout(life,3*time.Second)
   _=a.Orchestrator.ReconcileEmbedded(call,time.Now());cancel()
   if interval>0&&life.Err()==nil&&!time.Now().Before(next){
    call,cancel:=context.WithTimeout(life,3*time.Second)
    e:=a.Store.PassiveCheckpoint(call);cancel()
    a.Orchestrator.Events.Record("core","","maintenance.checkpoint",e==nil)
    next=time.Now().Add(interval)
   }
  }}
 }()
 return nil
}

// BeginShutdown cancels only background reconciliation and sweep tasks.
// Existing admitted requests keep their dependencies until the drain ends.
func(a *App) BeginShutdown(ctx context.Context)error{
 if err:=reliability.Lock(ctx,&a.workerMu);err!=nil{return err}
 defer a.workerMu.Unlock()
 a.workersClosed=true
 for _,stop:=range []context.CancelFunc{a.workerCancel,a.recoveryCancel,a.stopTransfers}{if stop!=nil{stop()}}
 return nil
}

func(a *App) Close()error{
 ctx,cancel:=context.WithTimeout(context.Background(),reliability.ShutdownBudget);defer cancel()
 return a.CloseContext(ctx)
}
// CloseContext uses one absolute deadline. Never close the database underneath
// a component that has not confirmed termination. The process supervisor is
// the final fallback for a stuck system call or handler.
func(a *App) CloseContext(ctx context.Context)error{
 if err:=a.BeginShutdown(ctx);err!=nil{return err}
 if err:=reliability.Lock(ctx,&a.closeMu);err!=nil{return err}
 defer a.closeMu.Unlock()
 if a.closed{return a.closeErr}
 if err:=a.Plane.Close(ctx);err!=nil{return err}
 for _,done:=range []<-chan struct{}{a.workerDone,a.recoveryDone,a.transferDone}{
  if err:=reliability.Wait(ctx,done);err!=nil{return err}
 }
 if a.workerSupervisor!=nil{if err:=a.workerSupervisor.Close(ctx);err!=nil{return err}}
 if a.Workers!=nil{a.Workers.Close()}
 if err:=a.Orchestrator.Close(ctx);err!=nil{return err}
 if a.Transfers!=nil{if err:=a.Transfers.Close(ctx);err!=nil{return err}}
 if a.SoftwareAcquisition!=nil{if err:=a.SoftwareAcquisition.CloseContext(ctx);err!=nil{return err}}
 if err:=ctx.Err();err!=nil{return err}
 a.closed=true
 a.closeErr=a.Store.Close()
 return a.closeErr
}
