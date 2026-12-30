// Package dataplane owns service sockets, separate from management and probes.
package dataplane

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/reliability"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/diagnostics"
	"github.com/fredsm/conflux-service-hub/internal/ingress"
	"github.com/fredsm/conflux-service-hub/internal/netbudget"
	"github.com/fredsm/conflux-service-hub/internal/netguard"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/transport"
)

const (
	reconcileInterval = 2 * time.Second
	maxConnections    = 64
)

type Dispatcher interface {
	DispatchHTTP(string, uint64, http.ResponseWriter, *http.Request) bool
}

type Status struct {
	ID                  string     `json:"id"`
	Address             string     `json:"address"`
	Protocol            string     `json:"protocol"`
	DesiredEnabled      bool       `json:"desired_enabled"`
	DesiredRevision     int64      `json:"desired_revision"`
	ObservedRevision    int64      `json:"observed_revision,omitempty"`
	State               string     `json:"state"`
	Code                string     `json:"code"`
	Ownership           string     `json:"ownership"`
	OwnerPID            int        `json:"owner_pid,omitempty"`
	HTTPTransport       string     `json:"http_transport,omitempty"`
	RetryAt             *time.Time `json:"retry_at,omitempty"`
	ConsecutiveFailures int        `json:"consecutive_failures,omitempty"`
}

type liveListener struct {
	plan         store.ListenerPlan
	server       *http.Server
	stopNetwork  context.CancelFunc
	shutdownHTTP func(context.Context) error
	drainNetwork func()
	done         chan struct{}
	owner        string
	ownerDone    <-chan struct{}
	process      ingress.OwnerListener
	pid          int
	started      time.Time
}

type drainAttempt struct {
	done chan struct{}
	err  error
}

type listenerRetry struct {
	generation, owner string
	failures          int
	next              time.Time
	code              string
}

type Manager struct {
	vault                               *store.Vault
	dispatch                            Dispatcher
	protected                           []netip.AddrPort
	events                              *diagnostics.Journal
	mu                                  sync.Mutex
	closeMu                             sync.Mutex
	closing                             atomic.Bool
	draining                            []*liveListener
	drainAttempt                        *drainAttempt
	requests                            *reliability.Gate
	live                                map[string]*liveListener
	status                              map[string]Status
	metrics                             map[string]*listenerCounters
	upstream                            upstreamCounters
	startedAt, lastAttempt, lastSuccess time.Time
	reconcileAttempts, reconcileErrors  uint64
	wake                                chan struct{}
	closed                              bool
	independent                         bool
	http3Preview                        map[string]string
	http3Upstreams map[string]connectivity.HTTPUpstreamMode
	http3OutboundPool *transport.HTTP3Pool
	http3OutboundSlots chan struct{}
	http3OutboundLife context.Context
	http3OutboundStop context.CancelFunc
	netBudget                           *netbudget.Pool
	netGuard                            *netguard.Guard
	retries                             map[string]listenerRetry
}

func New(v *store.Vault, d Dispatcher, j *diagnostics.Journal, protected []netip.AddrPort) (*Manager, error) {
	if v == nil || d == nil || len(protected) < 2 || len(protected) > 64 {
		return nil, connectivity.ErrInvalid
	}
	for _, a := range protected {
		if !a.IsValid() || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().Is4In6() {
			return nil, connectivity.ErrInvalid
		}
	}
	return &Manager{vault: v, dispatch: d, events: j, protected: append([]netip.AddrPort(nil), protected...), live: map[string]*liveListener{}, status: map[string]Status{}, metrics: map[string]*listenerCounters{}, startedAt: time.Now().UTC(), wake: make(chan struct{}, 1), requests: reliability.NewGate(reliability.ServiceRequests), netBudget: netbudget.New(netbudget.DefaultLimits()), netGuard: netguard.New(netguard.DefaultLimits()), retries: map[string]listenerRetry{}}, nil
}

// EnableIndependentIngress is a deployment-owned, in-process opt-in. No
// management draft can select the executable, IPC, or process credentials.
func (m *Manager) EnableIndependentIngress() error {
	if !ingress.Supported() {
		return ingress.ErrUnsupported
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.closing.Load() {
		return errors.New("service plane closed")
	}
	if len(m.http3Preview) != 0 {
		return connectivity.ErrConflict
	}
	if !m.independent {
		m.independent = true
		m.Notify()
	}
	return nil
}
func (m *Manager) ownership() string {
	if m.independent {
		return "independent"
	}
	return "embedded"
}
func (m *Manager) planOwner(p store.ListenerPlan) string {
	if p.Listener.Protocol == connectivity.UDPProtocol {
		return "embedded"
	}
	return m.ownership()
}
func (m *Manager) retryEligible(p store.ListenerPlan, owner string) bool {
	return owner == "independent" || connectivity.IsNetworkProtocol(p.Listener.Protocol) || m.http3Preview[p.ID] != ""
}
func (m *Manager) failedOwner(p store.ListenerPlan, code string, now time.Time) {
	r := m.retries[p.ID]
	owner := m.planOwner(p)
	if r.generation != p.Generation || r.owner != owner {
		r = listenerRetry{generation: p.Generation, owner: owner}
	}
	r.failures = min(r.failures+1, 5)
	r.code = code
	r.next = now.Add(min(time.Duration(1<<r.failures)*time.Second, 30*time.Second))
	m.retries[p.ID] = r
}
func (m *Manager) observed(s Status) Status {
	if l := m.live[s.ID]; l != nil {
		select {
		case <-l.ownerDone:
			s.State = "failed"
			s.Code = "owner_exited"
			s.ObservedRevision = 0
			s.OwnerPID = 0
			s.HTTPTransport = ""
		case <-l.done:
			s.State = "failed"
			s.Code = "listener_exited"
			if l.owner == "independent" {
				s.Code = "owner_exited"
			}
			s.ObservedRevision = 0
			s.OwnerPID = 0
			s.HTTPTransport = ""
		default:
		}
	}
	if s.RetryAt != nil {
		v := *s.RetryAt
		s.RetryAt = &v
	}
	return s
}

func (m *Manager) Notify() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}
func (m *Manager) Record(id, action string, ok bool) {
	if m.events != nil {
		m.events.Record("dataplane", id, action, ok)
	}
}

// Protection applies even when the management listener is on a different
// address in the same port namespace if a service bind is a wildcard.
func (m *Manager) Reserved(l connectivity.Listener) bool {
	if m.vault.TCPBindReserved(l) || m.vault.ForwardBindReserved(l) {
		return true
	}
	for _, a := range m.protected {
		if connectivity.BindConflict(l, connectivity.Listener{Address: a.String(), Protocol: l.Protocol}) {
			return true
		}
	}
	return false
}

func (m *Manager) Status(id string) (Status, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.status[id]
	return m.observed(s), ok
}

func (m *Manager) retire(ctx context.Context, id string) error {
	l := m.live[id]
	if l == nil {
		return nil
	}
	// On a security-relevant generation change, terminate existing sockets:
	// old TLS sessions must not linger. Request admission already fences
	// them before reconciliation. Process shutdown uses graceful draining.
	if l.stopNetwork != nil {
		l.stopNetwork()
	} else {
		_ = l.server.Close()
	}
	select {
	case <-l.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if l.process != nil {
		if e := l.process.Wait(ctx); e != nil {
			return e
		}
	}
	delete(m.live, id)
	m.Record(id, "close", true)
	return nil
}

func (m *Manager) Reconcile(ctx context.Context) (result error) {
	if err := reliability.Lock(ctx, &m.mu); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if m.closed || m.closing.Load() {
		return errors.New("service plane closed")
	}
	m.reconcileAttempts++
	m.lastAttempt = time.Now().UTC()
	defer func() {
		if result != nil {
			m.reconcileErrors++
		} else {
			m.lastSuccess = time.Now().UTC()
		}
	}()
	plans, err := m.vault.ActiveListenerPlans(ctx, time.Now())
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		for id := range m.live {
			_ = m.retire(ctx, id)
		}
		for id, s := range m.status {
			s.State = "failed"
			s.Code = "registry_unavailable"
			s.ObservedRevision = 0
			s.OwnerPID = 0
			s.HTTPTransport = ""
			s.RetryAt = nil
			m.status[id] = s
		}
		return err
	}
	now := time.Now().UTC()
	desired := map[string]store.ListenerPlan{}
	for i, p := range plans {
		if address := m.http3Preview[p.ID]; address != "" && p.Code == "ready" {
			p.Code = m.http3PlanCode(p, plans)
			plans[i] = p
		}
		if p.TCP != nil && p.Code == "ready" {
			checker, ok := m.dispatch.(interface {
				StreamReady(context.Context, string, uint64) bool
			})
			if !ok || !checker.StreamReady(ctx, p.TCP.FluxID, p.TCP.Revision) {
				p.Code = "flux_unavailable"
				plans[i] = p
			}
		}
		if p.UDP != nil && p.Code == "ready" {
			checker, ok := m.dispatch.(interface {
				StreamReady(context.Context, string, uint64) bool
			})
			if !ok || !checker.StreamReady(ctx, p.UDP.FluxID, p.UDP.Revision) {
				p.Code = "flux_unavailable"
				plans[i] = p
			}
		}
		if p.Forward != nil && p.Code == "ready" {
			checker, ok := m.dispatch.(interface {
				StreamReady(context.Context, string, uint64) bool
			})
			if !ok || !checker.StreamReady(ctx, p.Forward.FluxID, p.Forward.Revision) {
				p.Code = "flux_unavailable"
				plans[i] = p
			}
		}
		desired[p.ID] = p
	}
	for id, r := range m.retries {
		p, ok := desired[id]
		if !ok || p.Code != "ready" || p.Generation != r.generation || r.owner != m.planOwner(p) || m.Reserved(p.Listener) {
			delete(m.retries, id)
		}
	}
	// Retire every obsolete socket before attempting new binds. This also
	// handles address swaps and failed/expired TLS dependencies safely.
	for id, l := range m.live {
		p, ok := desired[id]
		owner := m.planOwner(p)
		dead := false
		select {
		case <-l.done:
			dead = true
		case <-l.ownerDone:
			dead = true
		default:
		}
		failed := dead && ok && p.Code == "ready" && p.Generation == l.plan.Generation && l.owner == owner && !m.Reserved(p.Listener)
		if !ok || p.Code != "ready" || p.Generation != l.plan.Generation || dead || m.Reserved(p.Listener) || l.owner != owner {
			if err := m.retire(ctx, id); err != nil {
				return err
			}
			if failed {
				if now.Sub(l.started) > 30*time.Second {
					delete(m.retries, id)
				}
				code := "listener_exited"
				if owner == "independent" {
					code = "owner_exited"
				}
				m.failedOwner(p, code, time.Now().UTC())
			}
		}
	}
	next := make(map[string]Status, len(plans))
	for _, p := range plans {
		owner := m.planOwner(p)
		counter := m.metrics[p.ID]
		if counter == nil {
			counter = &listenerCounters{}
			m.metrics[p.ID] = counter
		}
		s := Status{ID: p.ID, Address: p.Listener.Address, Protocol: p.Listener.Protocol, DesiredEnabled: p.Listener.Enabled, DesiredRevision: p.Revision, State: "disabled", Code: p.Code, Ownership: owner}
		if p.Listener.Enabled {
			switch {
			case p.Code != "ready":
				s.State = "failed"
			case m.Reserved(p.Listener):
				s.State = "failed"
				s.Code = "protected_address"
			default:
				if m.live[p.ID] == nil {
					retry := m.retries[p.ID]
					if now.Before(retry.next) {
						s.State = "failed"
						s.Code = retry.code
					} else if err := m.start(ctx, p, counter); err != nil {
						s.State = "failed"
						s.Code = "bind_failed"
						if m.retryEligible(p, owner) || retry.generation != "" {
							m.failedOwner(p, s.Code, time.Now().UTC())
						}
					}
				}
				if l := m.live[p.ID]; l != nil {
					s.State = "running"
					s.Code = "ready"
					s.ObservedRevision = p.Revision
					s.OwnerPID = l.pid
					if l.shutdownHTTP != nil {
						s.HTTPTransport = string(connectivity.HTTPIngressDual)
					}
					if now.Sub(l.started) > 30*time.Second {
						delete(m.retries, p.ID)
					}
				}
				if retry, ok := m.retries[p.ID]; ok {
					s.ConsecutiveFailures = retry.failures
					if s.State == "failed" {
						next := retry.next
						s.RetryAt = &next
					}
				}
			}
		}
		if old, ok := m.status[p.ID]; !ok || old.State != s.State || old.Code != s.Code || old.ObservedRevision != s.ObservedRevision {
			m.Record(p.ID, "reconcile", s.State != "failed")
		}
		next[p.ID] = s
	}
	for id := range m.metrics {
		if _, ok := desired[id]; !ok {
			delete(m.metrics, id)
		}
	}
	m.status = next
	return nil
}

func (m *Manager) start(ctx context.Context, p store.ListenerPlan, counter *listenerCounters) error {
	if p.Listener.Protocol == connectivity.TCPProtocol {
		return m.startTCP(ctx, p, counter)
	}
	if p.Listener.Protocol == connectivity.UDPProtocol {
		return m.startUDP(ctx, p, counter)
	}
	if p.Listener.Protocol == connectivity.ForwardProxyProtocol {
		return m.startForward(ctx, p, counter)
	}
	if !connectivity.IsHTTPListener(p.Listener.Protocol) {
		return connectivity.ErrInvalid
	}
	l, process, err := m.openTCPListener(ctx, p)
	if err != nil {
		return err
	}
	owner := m.planOwner(p)
	var ownerDone <-chan struct{}
	pid := 0
	if process != nil {
		ownerDone = process.Done()
		pid = process.PID()
	}
	limited := newBoundedListener(l, maxConnections, counter)
	srv := &http.Server{
		Handler:           m.handler(p, counter),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10,
		// Avoid logging attacker-controlled TLS errors or request material.
		ErrorLog:     log.New(io.Discard, "", 0),
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	var listener net.Listener = limited
	if p.Listener.Protocol == "https" {
		if p.TLS == nil {
			limited.Close()
			return connectivity.ErrTLSMaterial
		}
		cfg := p.TLS.Clone()
		original := cfg.GetConfigForClient
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			check, cancel := context.WithTimeout(hello.Context(), 3*time.Second)
			defer cancel()
			if err := m.vault.CheckServiceListener(check, p.ID, p.Generation, time.Now()); err != nil {
				counter.tlsGuardRejected.Add(1)
				return nil, connectivity.ErrTLSMaterial
			}
			if original != nil {
				next, err := original(hello)
				if err != nil {
					counter.tlsGuardRejected.Add(1)
				}
				return next, err
			}
			return nil, nil
		}
		srv.TLSConfig = cfg
		listener = tls.NewListener(limited, cfg)
	}
	if m.http3Preview[p.ID] != "" {
		// Both binds must succeed before either transport serves.
		if process != nil || m.independent {
			_ = listener.Close()
			return connectivity.ErrConflict
		}
		if err := m.startHTTP3Pair(ctx, p, counter, listener, srv); err != nil {
			_ = listener.Close()
			return err
		}
		return nil
	}
	live := &liveListener{plan: p, server: srv, done: make(chan struct{}), owner: owner, ownerDone: ownerDone, process: process, pid: pid, started: time.Now().UTC()}
	m.live[p.ID] = live
	go func() {
		err := srv.Serve(listener)
		// An unexpectedly dead acceptor must not leave old accepted sessions
		// running until the next reconciliation. Normal Shutdown still drains.
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = srv.Close()
			m.Record(p.ID, "owner.exit", false)
		}
		_ = listener.Close()
		close(live.done)
		m.Notify()
	}()
	return nil
}

// Run observes durable modifications and periodically revalidates material,
// including expiry and changes made through the Vault or direct store APIs.
// An individual bind failure never stops the management process.
func (m *Manager) Run(ctx context.Context) {
	ticker := time.NewTicker(reconcileInterval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil || m.closing.Load() {
			return
		}
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = m.Reconcile(bounded)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-m.wake:
		}
	}
}

// Close is bounded by the caller's context. Drain active requests across
// listeners in parallel; force close after the deadline. Do not hold the
// manager lock while waiting for the servers.
func (m *Manager) Close(ctx context.Context) (resultErr error) {
	m.closing.Store(true)
	if m.requests != nil {
		m.requests.CloseAdmission()
	}
	if err := reliability.Lock(ctx, &m.closeMu); err != nil {
		return err
	}
	defer m.closeMu.Unlock()
	if prev := m.drainAttempt; prev != nil {
		if err := reliability.Wait(ctx, prev.done); err != nil {
			return err
		}
		if prev.err == nil {
			m.draining = nil
		}
		m.drainAttempt = nil
	}
	if err := reliability.Lock(ctx, &m.mu); err != nil {
		return err
	}
	m.closed = true
	pool,stop:=m.http3OutboundPool,m.http3OutboundStop
	if pool!=nil{
		defer func(){resultErr=errors.Join(resultErr,pool.Wait(ctx));stop()}()
	}
	listeners := m.draining
	for id, l := range m.live {
		listeners = append(listeners, l)
		delete(m.live, id)
	}
	for id, s := range m.status {
		s.State = "stopped"
		s.Code = "shutdown"
		s.ObservedRevision = 0
		s.OwnerPID = 0
		s.HTTPTransport = ""
		s.RetryAt = nil
		m.status[id] = s
	}
	m.draining = listeners
	m.mu.Unlock()
	if pool!=nil{pool.Drain()}
	if len(listeners) == 0 {
		if m.requests != nil {
			return m.requests.Wait(ctx)
		}
		return nil
	}
	attempt := &drainAttempt{done: make(chan struct{})}
	m.drainAttempt = attempt
	go func() {
		var wg sync.WaitGroup
		errs := make(chan error, len(listeners))
		for _, l := range listeners {
			wg.Add(1)
			go func(l *liveListener) {
				defer wg.Done()
				var err error
				if l.shutdownHTTP != nil {
					err = l.shutdownHTTP(ctx)
				} else if l.stopNetwork != nil {
					drainNetwork(ctx, l)
				} else {
					err = l.server.Shutdown(ctx)
					if err != nil {
						_ = l.server.Close()
					}
				}
				select {
				case <-l.done:
				case <-ctx.Done():
					err = errors.Join(err, ctx.Err())
				}
				if l.process != nil {
					err = errors.Join(err, l.process.Wait(ctx))
				}
				if err != nil {
					errs <- err
				}
			}(l)
		}
		wg.Wait()
		close(errs)
		var result error
		for err := range errs {
			result = errors.Join(result, err)
		}
		attempt.err = result
		close(attempt.done)
	}()
	if err := reliability.Wait(ctx, attempt.done); err != nil {
		return err
	}
	result := attempt.err
	m.drainAttempt = nil
	if result == nil {
		m.draining = nil
	}
	if m.requests != nil {
		result = errors.Join(result, m.requests.Wait(ctx))
	}
	return result
}

// Every connection, including an incomplete TLS handshake, owns a bounded
// listener slot. Close wakes a blocked Accept even when all slots are taken.
type boundedListener struct {
	net.Listener
	slots     chan struct{}
	done      chan struct{}
	once      sync.Once
	counter   *listenerCounters
	ownerDone <-chan struct{}
}

func newBoundedListener(l net.Listener, n int, counter *listenerCounters) *boundedListener {
	b := &boundedListener{Listener: l, slots: make(chan struct{}, n), done: make(chan struct{}), counter: counter}
	if owner, ok := l.(ingress.OwnerListener); ok {
		b.ownerDone = owner.Done()
	}
	return b
}
func (l *boundedListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	case <-l.ownerDone:
		return nil, ingress.ErrUnavailable
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	l.counter.beginConnection()
	return &boundedConn{Conn: c, release: func() { dec(&l.counter.activeConnections); <-l.slots }}, nil
}
func (l *boundedListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type boundedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *boundedConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return net.ErrClosed
}
func (c *boundedConn) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }
