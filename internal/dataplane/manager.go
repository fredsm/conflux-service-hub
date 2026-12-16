// Package dataplane owns service sockets, separate from management and probes.
package dataplane

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

const (
	reconcileInterval = 2*time.Second
	maxConnections = 64
)

type Dispatcher interface {
	DispatchHTTP(string,uint64,http.ResponseWriter,*http.Request)bool
}

type Status struct {
	ID string `json:"id"`
	Address string `json:"address"`
	Protocol string `json:"protocol"`
	DesiredEnabled bool `json:"desired_enabled"`
	DesiredRevision int64 `json:"desired_revision"`
	ObservedRevision int64 `json:"observed_revision,omitempty"`
	State string `json:"state"`
	Code string `json:"code"`
}

type liveListener struct{
	plan store.ListenerPlan
	server *http.Server
	done chan struct{}
}

type Manager struct{
	vault *store.Vault
	dispatch Dispatcher
	protected []netip.AddrPort
	events *diagnostics.Journal
	mu sync.Mutex
	live map[string]*liveListener
	status map[string]Status
	metrics map[string]*listenerCounters
	upstream upstreamCounters
	startedAt,lastAttempt,lastSuccess time.Time
	reconcileAttempts,reconcileErrors uint64
	wake chan struct{}
	closed bool
}

func New(v *store.Vault,d Dispatcher,j *diagnostics.Journal,protected []netip.AddrPort)(*Manager,error){
	if v==nil||d==nil||len(protected)<2||len(protected)>64{return nil,connectivity.ErrInvalid}
	for _,a:=range protected{if !a.IsValid()||a.Port()==0||a.Addr().Zone()!=""||a.Addr().Is4In6(){return nil,connectivity.ErrInvalid}}
	return &Manager{vault:v,dispatch:d,events:j,protected:append([]netip.AddrPort(nil),protected...),live:map[string]*liveListener{},status:map[string]Status{},metrics:map[string]*listenerCounters{},startedAt:time.Now().UTC(),wake:make(chan struct{},1)},nil
}

func(m *Manager) Notify(){select{case m.wake<-struct{}{}:default:}}
func(m *Manager) Record(id,action string,ok bool){if m.events!=nil{m.events.Record("dataplane",id,action,ok)}}

// Protection applies even when the management listener is on a different
// address in the same port namespace if a service bind is a wildcard.
func(m *Manager) Reserved(l connectivity.Listener)bool{
	for _,a:=range m.protected{
		if connectivity.BindConflict(l,connectivity.Listener{Address:a.String()}){return true}
	}
	return false
}

func(m *Manager) Status(id string)(Status,bool){
	m.mu.Lock();defer m.mu.Unlock()
	s,ok:=m.status[id];return s,ok
}

func(m *Manager) retire(id string){
	l:=m.live[id];if l==nil{return}
	// On a security-relevant generation change, terminate existing sockets:
	// old TLS sessions must not linger. Request admission already fences
	// them before reconciliation. Process shutdown uses graceful draining.
	_ = l.server.Close()
	<-l.done
	delete(m.live,id)
	m.Record(id,"close",true)
}

func(m *Manager) Reconcile(ctx context.Context)(result error){
	m.mu.Lock();defer m.mu.Unlock()
	if m.closed{return errors.New("service plane closed")}
	m.reconcileAttempts++;m.lastAttempt=time.Now().UTC()
	defer func(){if result!=nil{m.reconcileErrors++}else{m.lastSuccess=time.Now().UTC()}}()
	plans,err:=m.vault.ActiveListenerPlans(ctx,time.Now())
	if err!=nil{
		if errors.Is(err,context.Canceled){return err}
		for id:=range m.live{m.retire(id)}
		for id,s:=range m.status{s.State="failed";s.Code="registry_unavailable";s.ObservedRevision=0;m.status[id]=s}
		return err
	}
	desired:=map[string]store.ListenerPlan{}
	for _,p:=range plans{desired[p.ID]=p}
	// Retire every obsolete socket before attempting new binds. This also
	// handles address swaps and failed/expired TLS dependencies safely.
	for id,l:=range m.live{
		p,ok:=desired[id]
		dead:=false;select{case <-l.done:dead=true;default:}
		if !ok||p.Code!="ready"||p.Generation!=l.plan.Generation||dead||m.Reserved(p.Listener){m.retire(id)}
	}
	next:=make(map[string]Status,len(plans))
	for _,p:=range plans{
		counter:=m.metrics[p.ID];if counter==nil{counter=&listenerCounters{};m.metrics[p.ID]=counter}
		s:=Status{ID:p.ID,Address:p.Listener.Address,Protocol:p.Listener.Protocol,DesiredEnabled:p.Listener.Enabled,DesiredRevision:p.Revision,State:"disabled",Code:p.Code}
		if p.Listener.Enabled{
			switch{
			case p.Code!="ready":s.State="failed"
			case m.Reserved(p.Listener):s.State="failed";s.Code="protected_address"
			default:
				if m.live[p.ID]==nil{
					if err:=m.start(ctx,p,counter);err!=nil{s.State="failed";s.Code="bind_failed"}else{s.State="running";s.Code="ready";s.ObservedRevision=p.Revision}
				}else{s.State="running";s.Code="ready";s.ObservedRevision=p.Revision}
			}
		}
		if old,ok:=m.status[p.ID];!ok||old.State!=s.State||old.Code!=s.Code||old.ObservedRevision!=s.ObservedRevision{m.Record(p.ID,"reconcile",s.State!="failed")}
		next[p.ID]=s
	}
	for id:=range m.metrics{if _,ok:=desired[id];!ok{delete(m.metrics,id)}}
	m.status=next
	return nil
}

func(m *Manager) start(ctx context.Context,p store.ListenerPlan,counter *listenerCounters)error{
	address,err:=netip.ParseAddrPort(p.Listener.Address);if err!=nil{return err}
	network:="tcp4";if address.Addr().Is6(){network="tcp6"}
	l,err:=(&net.ListenConfig{}).Listen(ctx,network,p.Listener.Address);if err!=nil{return err}
	limited:=newBoundedListener(l,maxConnections,counter)
	srv:=&http.Server{
		Handler:m.handler(p,counter),
		ReadHeaderTimeout:5*time.Second,ReadTimeout:30*time.Second,WriteTimeout:30*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:32<<10,
		// Avoid logging attacker-controlled TLS errors or request material.
		ErrorLog:log.New(io.Discard,"",0),
		TLSNextProto:map[string]func(*http.Server,*tls.Conn,http.Handler){},
	}
	var listener net.Listener=limited
	if p.Listener.Protocol=="https"{
		if p.TLS==nil{limited.Close();return connectivity.ErrTLSMaterial}
		cfg:=p.TLS.Clone()
		original:=cfg.GetConfigForClient
		cfg.GetConfigForClient=func(hello *tls.ClientHelloInfo)(*tls.Config,error){
			check,cancel:=context.WithTimeout(hello.Context(),3*time.Second);defer cancel()
			if err:=m.vault.CheckServiceListener(check,p.ID,p.Generation,time.Now());err!=nil{counter.tlsGuardRejected.Add(1);return nil,connectivity.ErrTLSMaterial}
			if original!=nil{next,err:=original(hello);if err!=nil{counter.tlsGuardRejected.Add(1)};return next,err}
			return nil,nil
		}
		srv.TLSConfig=cfg
		listener=tls.NewListener(limited,cfg)
	}
	live:=&liveListener{plan:p,server:srv,done:make(chan struct{})}
	m.live[p.ID]=live
	go func(){
		defer close(live.done)
		_ = srv.Serve(listener)
		_ = listener.Close()
		m.Notify()
	}()
	return nil
}

// Run observes durable modifications and periodically revalidates material,
// including expiry and changes made through the Vault or direct store APIs.
// An individual bind failure never stops the management process.
func(m *Manager) Run(ctx context.Context){
	ticker:=time.NewTicker(reconcileInterval);defer ticker.Stop()
	for {
		if ctx.Err()!=nil{return}
		bounded,cancel:=context.WithTimeout(ctx,5*time.Second);_ = m.Reconcile(bounded);cancel()
		select{case <-ctx.Done():return;case <-ticker.C:case <-m.wake:}
	}
}

// Close is bounded by the caller's context. Drain active requests across
// listeners in parallel; force close after the deadline. Do not hold the
// manager lock while waiting for the servers.
func(m *Manager) Close(ctx context.Context)error{
	m.mu.Lock()
	m.closed=true
	listeners:=make([]*liveListener,0,len(m.live))
	for id,l:=range m.live{listeners=append(listeners,l);delete(m.live,id)}
	for id,s:=range m.status{s.State="stopped";s.Code="shutdown";s.ObservedRevision=0;m.status[id]=s}
	m.mu.Unlock()
	var wg sync.WaitGroup
	errs:=make(chan error,len(listeners))
	for _,l:=range listeners{
		wg.Add(1);go func(l *liveListener){defer wg.Done();err:=l.server.Shutdown(ctx);if err!=nil{_ = l.server.Close();errs<-err};<-l.done}(l)
	}
	wg.Wait();close(errs)
	var result error;for err:=range errs{result=errors.Join(result,err)}
	return result
}

// Every connection, including an incomplete TLS handshake, owns a bounded
// listener slot. Close wakes a blocked Accept even when all slots are taken.
type boundedListener struct{
	net.Listener
	slots chan struct{}
	done chan struct{}
	once sync.Once
	counter *listenerCounters
}
func newBoundedListener(l net.Listener,n int,counter *listenerCounters)*boundedListener{return &boundedListener{Listener:l,slots:make(chan struct{},n),done:make(chan struct{}),counter:counter}}
func(l *boundedListener) Accept()(net.Conn,error){
	select{case l.slots<-struct{}{}:case <-l.done:return nil,net.ErrClosed}
	c,err:=l.Listener.Accept();if err!=nil{<-l.slots;return nil,err}
	l.counter.beginConnection()
	return &boundedConn{Conn:c,release:func(){dec(&l.counter.activeConnections);<-l.slots}},nil
}
func(l *boundedListener) Close()error{l.once.Do(func(){close(l.done)});return l.Listener.Close()}
type boundedConn struct{net.Conn;once sync.Once;release func()}
func(c *boundedConn) Close()error{err:=c.Conn.Close();c.once.Do(c.release);return err}
