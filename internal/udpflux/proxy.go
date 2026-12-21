// Package udpflux implements bounded, connected, per-source UDP sessions.
package udpflux

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"net"
	"net/netip"
	"sync"
	"time"
)

type key struct {
	lease  runtime.NetworkLease
	source netip.AddrPort
}
type session struct {
	queue chan []byte
	ctx   context.Context
}
type Proxy struct {
	id       string
	settings flux.NetworkSettings
	mu       sync.Mutex
	life     context.Context
	cancel   context.CancelFunc
	sessions map[key]*session
	idle     chan struct{}
	window   time.Time
	opened   int
}

func New(d flux.Definition) (*Proxy, error) {
	s, e := flux.NetworkSettingsFor(d)
	if e != nil || d.Type != flux.UDPProxyType {
		return nil, flux.ErrNetworkSettings
	}
	return &Proxy{id: d.ID, settings: s, sessions: make(map[key]*session)}, nil
}
func (p *Proxy) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if p.life != nil && p.life.Err() == nil {
		return nil
	}
	if len(p.sessions) != 0 {
		return flux.ErrNetworkUnavailable
	}
	p.life, p.cancel = context.WithCancel(context.Background())
	return nil
}
func (p *Proxy) Stop(ctx context.Context) error {
	p.mu.Lock()
	if p.cancel != nil {
		p.cancel()
	}
	idle, n := p.idle, len(p.sessions)
	p.mu.Unlock()
	if n == 0 {
		return nil
	}
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (p *Proxy) DispatchDatagram(ctx context.Context, lease runtime.NetworkLease, source netip.AddrPort, b []byte) error {
	a, ok := runtime.AdmittedDatagram(ctx, lease, source)
	if !ok || lease.FluxID != p.id || lease.ListenerID != p.settings.ListenerID || len(b) == 0 || len(b) > p.settings.MaxDatagramBytes || ctx.Err() != nil {
		return flux.ErrNetworkUnavailable
	}
	k := key{lease, source}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.life == nil || p.life.Err() != nil {
		return flux.ErrNetworkUnavailable
	}
	s := p.sessions[k]
	if s == nil {
		now := time.Now()
		if now.Sub(p.window) >= time.Second {
			p.window = now
			p.opened = 0
		}
		if len(p.sessions) >= p.settings.MaxSessions || p.opened >= min(64, p.settings.MaxSessions) {
			return flux.ErrNetworkUnavailable
		}
		release, ok := a.Reserve()
		if !ok {
			return flux.ErrNetworkUnavailable
		}
		p.opened++
		life, cancel := context.WithTimeout(ctx, time.Duration(p.settings.MaxDurationSeconds)*time.Second)
		stop := context.AfterFunc(p.life, cancel)
		if len(p.sessions) == 0 {
			p.idle = make(chan struct{})
		}
		s = &session{make(chan []byte, 4), life}
		p.sessions[k] = s
		go func() {
			defer func() {
				cancel()
				stop()
				p.mu.Lock()
				delete(p.sessions, k)
				release()
				if len(p.sessions) == 0 {
					close(p.idle)
				}
				p.mu.Unlock()
			}()
			p.run(s, a)
		}()
	}
	if s.ctx.Err() != nil || len(s.queue) >= cap(s.queue) {
		return flux.ErrNetworkUnavailable
	}
	// The listener reuses its receive buffer. Only bounded queued copies escape.
	select {
	case s.queue <- append([]byte(nil), b...):
		return nil
	default:
		return flux.ErrNetworkUnavailable
	}
}
func (p *Proxy) run(s *session, a runtime.DatagramAdmission) {
	ctx := s.ctx
	c, e := a.Dial(ctx)
	if e != nil {
		a.Report("failed", 0)
		return
	}
	defer c.Close()
	if e = a.Check(ctx); e != nil {
		a.Report("failed", 0)
		return
	}
	a.Report("admitted", 0)
	// Reader and session loop share only a bounded response channel; the loop
	// owns all credit, timers and counters. Closing the socket unblocks Read.
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	replies := make(chan []byte, 1)
	done := make(chan struct{})
	readEnd := make(chan struct{})
	defer func() { close(readEnd); c.Close(); <-done }()
	go readReplies(ctx, c, p.settings.MaxDatagramBytes, replies, done, readEnd, a.Report)
	idle := time.NewTimer(time.Duration(p.settings.IdleSeconds) * time.Second)
	defer idle.Stop()
	check := time.NewTicker(2 * time.Second)
	defer check.Stop()
	var sent, received int64
	var requests, responses uint64
	window := time.Now()
	outPackets, inPackets := 0, 0
	permit := func(out bool) bool {
		now := time.Now()
		if now.Sub(window) >= time.Second {
			window = now
			outPackets, inPackets = 0, 0
		}
		count := &inPackets
		if out {
			count = &outPackets
		}
		if *count >= p.settings.MaxPacketsPerSecond {
			return false
		}
		(*count)++
		return true
	}
	touch := func() { idle.Reset(time.Duration(p.settings.IdleSeconds) * time.Second) }
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-idle.C:
			return
		case <-check.C:
			if a.Check(ctx) != nil {
				a.Report("failed", 0)
				return
			}
		case b := <-s.queue:
			if int64(len(b)) > p.settings.MaxBytesPerSession-sent-received {
				return
			}
			if !permit(true) {
				a.Report("drop", 1)
				continue
			}
			if c.SetWriteDeadline(time.Now().Add(time.Second)) != nil {
				return
			}
			n, e := c.Write(b)
			if e != nil || n != len(b) {
				a.Report("failed", 0)
				return
			}
			sent += int64(n)
			requests++
			a.Report("out", uint64(n))
			touch()
		case b := <-replies:
			n := int64(len(b))
			// No unsolicited or unbounded amplified responses. A session may return
			// at most one response packet per forwarded request and 4x request bytes.
			if responses >= requests || received+n > 4*sent {
				a.Report("amplification", 1)
				continue
			}
			if !permit(false) {
				a.Report("drop", 1)
				continue
			}
			if n > p.settings.MaxBytesPerSession-sent-received {
				return
			}
			if a.Reply(b) != nil {
				a.Report("failed", 0)
				return
			}
			received += n
			responses++
			a.Report("in", uint64(n))
			touch()
		}
	}
}
func readReplies(ctx context.Context, c net.Conn, max int, replies chan<- []byte, done chan<- struct{}, end <-chan struct{}, report func(string, uint64)) {
	defer close(done)
	buf := make([]byte, 65536)
	for {
		n, e := c.Read(buf)
		if e != nil {
			return
		}
		if n == 0 || n > max {
			report("drop", 1)
			continue
		}
		if len(replies) >= cap(replies) {
			report("drop", 1)
			continue
		}
		select {
		case replies <- append([]byte(nil), buf[:n]...):
		case <-ctx.Done():
			return
		case <-end:
			return
		default:
			report("drop", 1)
		}
	}
}
