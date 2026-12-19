package workeripc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"sync"
	"time"
)

const maxLaunches = 64

// Source returns configuration from the authoritative Core for the precise
// supervisor-supplied plan. It must honor context cancellation and must
// never return resolved secrets or perform runtime preparation.
type Source func(context.Context, Plan) (Snapshot, error)

type launch struct {
	peer   Peer
	plan   Plan
	hash   [32]byte
	expiry time.Time
	state  string
}

type Broker struct {
	mu       sync.Mutex
	closed   bool
	launches map[string]*launch
	source   Source
	now      func() time.Time
}

func NewBroker(source Source) *Broker {
	return &Broker{launches: map[string]*launch{}, source: source, now: time.Now}
}

// Issue is an in-process supervisor API, never an IPC operation. A ticket
// is one-use, bound to the kernel peer and immutable assignment plan.
// The caller transfers it privately to the intended supervisor-owned process.
func (b *Broker) Issue(peer Peer, p Plan) (string, error) {
	if b.source == nil || !peer.valid() || p.Validate() != nil {
		return "", ErrDenied
	}
	var secret [32]byte
	if _, e := rand.Read(secret[:]); e != nil {
		return "", ErrUnavailable
	}
	defer clear(secret[:])
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.prune(now)
	if b.closed || len(b.launches) >= maxLaunches || b.launches[p.WorkerID] != nil {
		return "", ErrDenied
	}
	// Prevent one process or Flux assignment registering under a second ID.
	for _, l := range b.launches {
		if l.peer == peer {
			return "", ErrDenied
		}
		for _, a := range l.plan.Assignments {
			for _, candidate := range p.Assignments {
				if a.FluxID == candidate.FluxID {
					return "", ErrDenied
				}
			}
		}
		if p.GroupID != "" && l.plan.GroupID == p.GroupID {
			return "", ErrDenied
		}
	}
	b.launches[p.WorkerID] = &launch{peer: peer, plan: p.Clone(), hash: sha256.Sum256(secret[:]), expiry: now.Add(TicketLifetime), state: "pending"}
	return hex.EncodeToString(secret[:]), nil
}
func (b *Broker) prune(now time.Time) {
	for id, l := range b.launches {
		if !now.Before(l.expiry) {
			delete(b.launches, id)
		}
	}
}

// Close permanently invalidates all pending or registered launch metadata.
func (b *Broker) Close()           { b.mu.Lock(); b.closed = true; clear(b.launches); b.mu.Unlock() }
func (b *Broker) Revoke(id string) { b.mu.Lock(); delete(b.launches, id); b.mu.Unlock() }

// Registrations are bounded, process-local metadata, not proof that a
// worker is alive or running a Flux. No credential/ticket is returned.
type Registration struct {
	WorkerID  string
	Peer      Peer
	Plan      Plan
	ExpiresAt time.Time
}

func (b *Broker) Registration(id string) (Registration, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.prune(b.now())
	l := b.launches[id]
	if l == nil || l.state != "registered" {
		return Registration{}, false
	}
	return Registration{id, l.peer, l.plan.Clone(), l.expiry}, true
}
func (b *Broker) discard(id string, l *launch) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.launches[id] == l {
		delete(b.launches, id)
	}
}
func (b *Broker) register(ctx context.Context, peer Peer, req registerRequest) (Snapshot, *launch, error) {
	if req.Version != Version || req.Operation != "register" || !validID(req.WorkerID) || len(req.Ticket) != 64 || !peer.valid() {
		return Snapshot{}, nil, ErrDenied
	}
	var raw [32]byte
	if _, e := hex.Decode(raw[:], []byte(req.Ticket)); e != nil {
		return Snapshot{}, nil, ErrDenied
	}
	hash := sha256.Sum256(raw[:])
	clear(raw[:])
	b.mu.Lock()
	now := b.now()
	b.prune(now)
	l := b.launches[req.WorkerID]
	if l == nil || l.state != "pending" || l.peer != peer || subtle.ConstantTimeCompare(l.hash[:], hash[:]) != 1 {
		b.mu.Unlock()
		return Snapshot{}, nil, ErrDenied
	}
	l.state = "resolving"
	clear(l.hash[:])
	plan := l.plan.Clone()
	b.mu.Unlock()
	snapshot, e := b.source(ctx, plan.Clone())
	if e != nil || ctx.Err() != nil || snapshot.Validate(plan) != nil {
		b.discard(req.WorkerID, l)
		return Snapshot{}, nil, ErrUnavailable
	}
	// Ensure the full outgoing frame fits before marking registration successful.
	frame, e := encodeFrame(registerReply{Version: Version, Code: "registered", Snapshot: &snapshot})
	if e != nil {
		b.discard(req.WorkerID, l)
		return Snapshot{}, nil, ErrUnavailable
	}
	clear(frame)
	b.mu.Lock()
	defer b.mu.Unlock()
	now = b.now()
	if b.launches[req.WorkerID] != l || !now.Before(l.expiry) || ctx.Err() != nil {
		if b.launches[req.WorkerID] == l {
			delete(b.launches, req.WorkerID)
		}
		return Snapshot{}, nil, ErrDenied
	}
	l.state = "registered"
	l.expiry = now.Add(RegistrationLifetime)
	return snapshot, l, nil
}
