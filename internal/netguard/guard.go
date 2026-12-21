// Package netguard bounds source-based admission work for network services.
// Keys are transient, never persisted or exported in diagnostics.
package netguard

import (
	"net/netip"
	"sync"
	"time"
)

type Limits struct {
	Sources                int `json:"sources"`
	StreamAttempts         int `json:"stream_attempts_per_second"`
	SourceStreamAttempts   int `json:"source_stream_attempts_per_second"`
	SourceStreams          int `json:"source_streams"`
	PacketAttempts         int `json:"packet_attempts_per_second"`
	SourcePacketAttempts   int `json:"source_packet_attempts_per_second"`
	DatagramAttempts       int `json:"datagram_attempts_per_second"`
	SourceDatagramAttempts int `json:"source_datagram_attempts_per_second"`
	SourceDatagrams        int `json:"source_datagrams"`
	Handshakes             int `json:"handshakes"`
}

func DefaultLimits() Limits {
	return Limits{Sources: 4096, StreamAttempts: 512, SourceStreamAttempts: 64, SourceStreams: 32, PacketAttempts: 20000, SourcePacketAttempts: 2000, DatagramAttempts: 128, SourceDatagramAttempts: 32, SourceDatagrams: 32, Handshakes: 64}
}

const sourceIdle = time.Minute

type Snapshot struct {
	Limits                Limits `json:"limits"`
	TrackedSources        int    `json:"tracked_sources"`
	ActiveStreams         int    `json:"active_streams"`
	ActiveDatagrams       int    `json:"active_datagrams"`
	ActiveHandshakes      int    `json:"active_handshakes"`
	InvalidSource         uint64 `json:"invalid_source"`
	SourceTableRejected   uint64 `json:"source_table_rejected"`
	GlobalRateRejected    uint64 `json:"global_rate_rejected"`
	SourceRateRejected    uint64 `json:"source_rate_rejected"`
	SourceSessionRejected uint64 `json:"source_session_rejected"`
	HandshakeRejected     uint64 `json:"handshake_rejected"`
}

type counts struct {
	window                   time.Time
	stream, packet, datagram int
}

func (c *counts) reset(now time.Time) {
	if c.window.IsZero() || now.Sub(c.window) >= time.Second {
		*c = counts{window: now}
	}
}

type source struct {
	rates              counts
	last               time.Time
	streams, datagrams int
}
type Guard struct {
	mu        sync.Mutex
	state     Snapshot
	global    counts
	sources   map[netip.Addr]*source
	nextSweep time.Time
}

func New(l Limits) *Guard {
	return &Guard{state: Snapshot{Limits: l}, sources: make(map[netip.Addr]*source)}
}

// Canonical IPv4 and IPv6 /64 grouping prevents source port churn and IPv6
// interface-address rotation from granting additional admission budgets.
func sourceKey(a netip.Addr) (netip.Addr, bool) {
	if !a.IsValid() || a.Zone() != "" {
		return netip.Addr{}, false
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsMulticast() {
		return netip.Addr{}, false
	}
	if a.Is6() {
		a = netip.PrefixFrom(a, 64).Masked().Addr()
	}
	return a, true
}
func (g *Guard) sweep(now time.Time) {
	if now.Before(g.nextSweep) {
		return
	}
	g.nextSweep = now.Add(time.Second)
	for key, s := range g.sources {
		if s.streams == 0 && s.datagrams == 0 && now.Sub(s.last) >= sourceIdle {
			delete(g.sources, key)
		}
	}
}

type operation int

const (
	stream operation = iota
	packet
	datagram
)

func (g *Guard) admit(a netip.Addr, op operation, now time.Time) (func(), bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key, ok := sourceKey(a)
	if !ok {
		g.state.InvalidSource++
		return nil, false
	}
	g.sweep(now)
	l := g.state.Limits
	g.global.reset(now)
	var total *int
	var globalLimit int
	switch op {
	case stream:
		total = &g.global.stream
		globalLimit = l.StreamAttempts
	case packet:
		total = &g.global.packet
		globalLimit = l.PacketAttempts
	case datagram:
		total = &g.global.datagram
		globalLimit = l.DatagramAttempts
	default:
		return nil, false
	}
	if *total >= globalLimit {
		g.state.GlobalRateRejected++
		return nil, false
	}
	// Count attempts even if a source bucket subsequently rejects them.
	(*total)++
	s := g.sources[key]
	if s == nil {
		if len(g.sources) >= l.Sources {
			g.state.SourceTableRejected++
			return nil, false
		}
		s = &source{}
		g.sources[key] = s
	}
	s.last = now
	s.rates.reset(now)
	var attempts, active, allActive *int
	var rateLimit, sessionLimit int
	switch op {
	case stream:
		attempts = &s.rates.stream
		rateLimit = l.SourceStreamAttempts
		active = &s.streams
		allActive = &g.state.ActiveStreams
		sessionLimit = l.SourceStreams
	case packet:
		attempts = &s.rates.packet
		rateLimit = l.SourcePacketAttempts
	case datagram:
		attempts = &s.rates.datagram
		rateLimit = l.SourceDatagramAttempts
		active = &s.datagrams
		allActive = &g.state.ActiveDatagrams
		sessionLimit = l.SourceDatagrams
	}
	if *attempts >= rateLimit {
		g.state.SourceRateRejected++
		return nil, false
	}
	(*attempts)++
	if active == nil {
		return nil, true
	}
	if *active >= sessionLimit {
		g.state.SourceSessionRejected++
		return nil, false
	}
	(*active)++
	(*allActive)++
	var once sync.Once
	return func() { once.Do(func() { g.mu.Lock(); defer g.mu.Unlock(); (*active)--; (*allActive)-- }) }, true
}

func (g *Guard) ReserveStream(a netip.Addr, now time.Time) (func(), bool) {
	return g.admit(a, stream, now)
}
func (g *Guard) PermitPacket(a netip.Addr, now time.Time) bool {
	_, ok := g.admit(a, packet, now)
	return ok
}
func (g *Guard) ReserveDatagram(a netip.Addr, now time.Time) (func(), bool) {
	return g.admit(a, datagram, now)
}
func (g *Guard) ReserveHandshake() (func(), bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state.ActiveHandshakes >= g.state.Limits.Handshakes {
		g.state.HandshakeRejected++
		return nil, false
	}
	g.state.ActiveHandshakes++
	var once sync.Once
	return func() { once.Do(func() { g.mu.Lock(); defer g.mu.Unlock(); g.state.ActiveHandshakes-- }) }, true
}
func (g *Guard) Snapshot(now time.Time) Snapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweep(now)
	s := g.state
	s.TrackedSources = len(g.sources)
	return s
}
