package dataplane

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/netbudget"
	"github.com/fredsm/conflux-service-hub/internal/transport"
)

const maxHTTP3PreviewUpstreams = 16

func ParseHTTP3UpstreamPreview(raw string) (map[string]connectivity.HTTPUpstreamMode, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 2048 {
		return nil, connectivity.ErrInvalid
	}
	out := make(map[string]connectivity.HTTPUpstreamMode)
	for _, entry := range strings.Split(raw, ",") {
		id, value, ok := strings.Cut(entry, "=")
		mode := connectivity.HTTPUpstreamMode(value)
		if !ok || !connectivity.ValidID(id) || (mode != connectivity.HTTPUpstreamPreferH3 && mode != connectivity.HTTPUpstreamRequireH3) || len(out) >= maxHTTP3PreviewUpstreams {
			return nil, connectivity.ErrInvalid
		}
		if _, exists := out[id]; exists {
			return nil, connectivity.ErrConflict
		}
		out[id] = mode
	}
	return out, nil
}

// EnableHTTP3UpstreamPreview is startup-only, independent of listener
// placement. Registry/API/Flux settings cannot enable the new transport.
func (m *Manager) EnableHTTP3UpstreamPreview(raw string) error {
	modes, err := ParseHTTP3UpstreamPreview(raw)
	if err != nil || len(modes) == 0 {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.closing.Load() || m.reconcileAttempts != 0 || m.upstream.attempts.Load() != 0 || len(m.http3Upstreams) != 0 {
		return connectivity.ErrConflict
	}
	m.http3Upstreams = modes
	m.http3OutboundPool = transport.NewHTTP3Pool()
	m.http3OutboundSlots = make(chan struct{}, maxHTTP3PreviewUpstreams)
	m.http3OutboundLife, m.http3OutboundStop = context.WithCancel(context.Background())
	return nil
}

func (m *Manager) upstreamContext(ctx context.Context, id, kind, fluxID string, revision uint64, index int) context.Context {
	m.mu.Lock()
	mode, ok := m.http3Upstreams[id]
	slots := m.http3OutboundSlots
	life := m.http3OutboundLife
	pool := m.http3OutboundPool
	m.mu.Unlock()
	if !ok {
		return ctx
	}
	return transport.WithHTTP3Upstream(ctx, transport.HTTP3UpstreamSelection{ID: id, Scope: fmt.Sprintf("%s/%s/%d/%d", kind, fluxID, revision, index), Mode: mode, Lifetime: life, Pool: pool,
		ReserveStream: func() (func(), bool) {
			if m.closing.Load() {
				return nil, false
			}
			return m.netBudget.Reserve(netbudget.Stream, netbudget.StreamBufferBytes)
		},
		Admit: func() (func(), func(), bool) {
			if m.closing.Load() {
				return nil, nil, false
			}
			select {
			case slots <- struct{}{}:
			default:
				return nil, nil, false
			}
			session, ok := m.netBudget.Reserve(netbudget.Stream, http3PreviewConnectionWeight)
			if !ok {
				<-slots
				return nil, nil, false
			}
			setup, ok := m.netBudget.ReserveSetup()
			if !ok {
				session()
				<-slots
				return nil, nil, false
			}
			handshake, ok := m.netGuard.ReserveHandshake()
			if !ok {
				setup()
				session()
				<-slots
				return nil, nil, false
			}
			setupDone := func() { handshake(); setup() }
			peak(&m.upstream.h3ActiveConnections,&m.upstream.h3PeakConnections)
            var once sync.Once
            release := func() { once.Do(func() { setupDone(); dec(&m.upstream.h3ActiveConnections); session(); <-slots }) }
			return release, setupDone, true
		},
		Observe: func(event string) {
			switch event {
			case "connected":
				m.upstream.h3Connections.Add(1)
			case "reused":
				m.upstream.h3Reused.Add(1)
			case "handshake-failed":
                m.upstream.h3HandshakeFailed.Add(1)
            case "stream-start":
                m.upstream.h3StreamsStarted.Add(1)
                peak(&m.upstream.h3ActiveStreams,&m.upstream.h3PeakStreams)
            case "stream-end":
                dec(&m.upstream.h3ActiveStreams)
            case "stream-rejected":
				m.upstream.h3StreamRejected.Add(1)
			case "attempt":
				m.upstream.h3Attempts.Add(1)
			case "fallback":
				m.upstream.h3Fallbacks.Add(1)
			case "response":
				m.upstream.h3Responses.Add(1)
			case "failed":
				m.upstream.h3Failed.Add(1)
			}
		},
	})
}
