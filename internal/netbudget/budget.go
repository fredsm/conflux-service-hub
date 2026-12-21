// Package netbudget owns process-local budgets for admitted network
// listeners. It neither trusts management input nor owns sockets.
package netbudget

import "sync"

type Kind uint8

const (
	Stream Kind = iota + 1
	Datagram
)

// Limits bound active sessions, estimated buffer reservations and concurrent
// destination setup operations. Buffer reservations are accounting weights,
// not an OS or Go heap memory limit.
type Limits struct {
	Sessions          int   `json:"sessions"`
	StreamSessions    int   `json:"stream_sessions"`
	DatagramSessions  int   `json:"datagram_sessions"`
	BufferBytes       int64 `json:"buffer_bytes"`
	DestinationSetups int   `json:"destination_setups"`
}

func DefaultLimits() Limits {
	return Limits{Sessions: 512, StreamSessions: 256, DatagramSessions: 256, BufferBytes: 128 << 20, DestinationSetups: 32}
}

const StreamBufferBytes int64 = 256 << 10

// Include the 64KiB receive buffer, bounded queues, active packet copies and
// session bookkeeping. Kernel socket buffers and runtime overhead are not
// included; this is deliberately a conservative application-level weight.
func DatagramBufferBytes(maxDatagram int) int64 {
	if maxDatagram < 1 || maxDatagram > 65507 {
		return 0
	}
	return (80 << 10) + int64(maxDatagram)*7
}

type Snapshot struct {
	Limits                  Limits `json:"limits"`
	ActiveSessions          int    `json:"active_sessions"`
	ActiveStreams           int    `json:"active_streams"`
	ActiveDatagrams         int    `json:"active_datagrams"`
	ReservedBufferBytes     int64  `json:"reserved_buffer_bytes"`
	ActiveDestinationSetups int    `json:"active_destination_setups"`
	PeakSessions            int    `json:"peak_sessions"`
	PeakBufferBytes         int64  `json:"peak_buffer_bytes"`
	PeakDestinationSetups   int    `json:"peak_destination_setups"`
	SessionRejected         uint64 `json:"session_rejected"`
	BufferRejected          uint64 `json:"buffer_rejected"`
	SetupRejected           uint64 `json:"setup_rejected"`
}
type Pool struct {
	mu    sync.Mutex
	state Snapshot
}

// New is for trusted startup and tests. Invalid limits fail closed.
func New(l Limits) *Pool           { return &Pool{state: Snapshot{Limits: l}} }
func (p *Pool) Snapshot() Snapshot { p.mu.Lock(); defer p.mu.Unlock(); return p.state }

// Reserve is nonblocking. Release is idempotent and may run on any session
// exit path without underflow. No goroutine or queue is created on denial.
func (p *Pool) Reserve(kind Kind, weight int64) (func(), bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := &p.state
	l := s.Limits
	if s.ActiveSessions >= l.Sessions || kind != Stream && kind != Datagram ||
		kind == Stream && s.ActiveStreams >= l.StreamSessions || kind == Datagram && s.ActiveDatagrams >= l.DatagramSessions {
		s.SessionRejected++
		return nil, false
	}
	if weight <= 0 || weight > l.BufferBytes-s.ReservedBufferBytes {
		s.BufferRejected++
		return nil, false
	}
	s.ActiveSessions++
	s.ReservedBufferBytes += weight
	if kind == Stream {
		s.ActiveStreams++
	} else {
		s.ActiveDatagrams++
	}
	s.PeakSessions = max(s.PeakSessions, s.ActiveSessions)
	s.PeakBufferBytes = max(s.PeakBufferBytes, s.ReservedBufferBytes)
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			s.ActiveSessions--
			s.ReservedBufferBytes -= weight
			if kind == Stream {
				s.ActiveStreams--
			} else {
				s.ActiveDatagrams--
			}
		})
	}, true
}
func (p *Pool) ReserveSetup() (func(), bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := &p.state
	if s.ActiveDestinationSetups >= s.Limits.DestinationSetups {
		s.SetupRejected++
		return nil, false
	}
	s.ActiveDestinationSetups++
	s.PeakDestinationSetups = max(s.PeakDestinationSetups, s.ActiveDestinationSetups)
	var once sync.Once
	return func() { once.Do(func() { p.mu.Lock(); s.ActiveDestinationSetups--; p.mu.Unlock() }) }, true
}
