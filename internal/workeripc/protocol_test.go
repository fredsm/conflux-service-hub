package workeripc

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func testPlan() Plan {
	return Plan{WorkerID: "worker-a", Mode: "dedicated-worker", Assignments: []Assignment{{FluxID: "flux-a", Revision: 3}}}
}
func testSnapshot(p Plan) Snapshot {
	return Snapshot{Plan: p.Clone(), Fluxes: []FluxSnapshot{{Assignment: p.Assignments[0], Definition: json.RawMessage(`{"id":"flux-a","runtime":"dedicated-worker","enabled":true}`), Pins: []Pin{{Kind: "resource", ID: "origin", Revision: 2}}}}}
}
func testSource(_ context.Context, p Plan) (Snapshot, error) { return testSnapshot(p), nil }
func request(p Plan, ticket string) registerRequest {
	return registerRequest{Version: Version, Operation: "register", WorkerID: p.WorkerID, Ticket: ticket}
}
func TestFrameValidation(t *testing.T) {
	req := request(testPlan(), "token")
	var buf bytes.Buffer
	if e := writeFrame(&buf, req); e != nil {
		t.Fatal(e)
	}
	var got registerRequest
	if e := readFrame(&buf, &got); e != nil || got != req {
		t.Fatal(got, e)
	}
	for _, raw := range []string{`{"version":1,"version":1}`, `{"version":1,"Version":1}`, `{"unknown":true}`, `{"version":1} {}`, `{"ticket":{"x":1,"x":2}}`} {
		if e := decode([]byte(raw), &got); e == nil {
			t.Fatal("accepted", raw)
		}
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], MaxFrame+1)
	if e := readFrame(bytes.NewReader(h[:]), &got); !errors.Is(e, ErrProtocol) {
		t.Fatal(e)
	}
	binary.BigEndian.PutUint32(h[:], 10)
	if e := readFrame(bytes.NewReader(h[:]), &got); e == nil {
		t.Fatal("truncated frame accepted")
	}
	p := testPlan()
	s := testSnapshot(p)
	if e := s.Validate(p); e != nil {
		t.Fatal(e)
	}
	s.Fluxes[0].Assignment.Revision++
	if e := s.Validate(p); e == nil {
		t.Fatal("stale assignment accepted")
	}
	s = testSnapshot(p)
	s.Fluxes[0].Definition = json.RawMessage(`{"id":"flux-a","id":"flux-a","runtime":"dedicated-worker","enabled":true}`)
	if e := s.Validate(p); e == nil {
		t.Fatal("ambiguous definition accepted")
	}
	p.Assignments = append(p.Assignments, p.Assignments[0])
	if e := p.Validate(); e == nil {
		t.Fatal("duplicate assignment accepted")
	}
}
func TestBrokerTicketAndRegistration(t *testing.T) {
	b := NewBroker(testSource)
	now := time.Unix(100, 0)
	b.now = func() time.Time { return now }
	peer := Peer{UID: 1001, GID: 1001, PID: 123}
	p := testPlan()
	ctx := context.Background()
	ticket, e := b.Issue(peer, p)
	if e != nil {
		t.Fatal(e)
	}
	candidate := p.Clone()
	candidate.WorkerID = "worker-b"
	if _, e = b.Issue(Peer{UID: 1001, GID: 1001, PID: 124}, candidate); !errors.Is(e, ErrDenied) {
		t.Fatal("duplicate flux", e)
	}
	if _, _, e = b.register(ctx, Peer{UID: 1001, GID: 1001, PID: 124}, request(p, ticket)); !errors.Is(e, ErrDenied) {
		t.Fatal("wrong peer", e)
	}
	p.Assignments[0].Revision = 999
	original := testPlan()
	if s, _, e := b.register(ctx, peer, request(original, ticket)); e != nil || s.Validate(original) != nil {
		t.Fatal(s, e)
	}
	if _, _, e = b.register(ctx, peer, request(original, ticket)); !errors.Is(e, ErrDenied) {
		t.Fatal("replay", e)
	}
	r, ok := b.Registration(p.WorkerID)
	if !ok || !r.Plan.equal(original) {
		t.Fatal(r, ok)
	}
	r.Plan.Assignments[0].Revision = 10
	if r, ok = b.Registration(p.WorkerID); !ok || !r.Plan.equal(original) {
		t.Fatal("registration mutated")
	}
	now = now.Add(RegistrationLifetime)
	if _, ok = b.Registration(p.WorkerID); ok {
		t.Fatal("expired registration")
	}
	ticket, e = b.Issue(peer, original)
	if e != nil {
		t.Fatal(e)
	}
	now = now.Add(TicketLifetime)
	if _, _, e = b.register(ctx, peer, request(original, ticket)); !errors.Is(e, ErrDenied) {
		t.Fatal("expired ticket", e)
	}
	b.Close()
	if _, e = b.Issue(peer, original); !errors.Is(e, ErrDenied) {
		t.Fatal("closed", e)
	}
}
func TestBrokerRevocationDuringResolution(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	b := NewBroker(func(_ context.Context, p Plan) (Snapshot, error) {
		close(started)
		<-finish
		return testSnapshot(p), nil
	})
	peer := Peer{UID: 1001, GID: 1001, PID: 123}
	p := testPlan()
	ticket, e := b.Issue(peer, p)
	if e != nil {
		t.Fatal(e)
	}
	result := make(chan error, 1)
	go func() { _, _, e := b.register(context.Background(), peer, request(p, ticket)); result <- e }()
	<-started
	b.Revoke(p.WorkerID)
	close(finish)
	if e := <-result; !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	if _, ok := b.Registration(p.WorkerID); ok {
		t.Fatal("revoked registration")
	}
}
func TestBrokerRejectsMismatchedSource(t *testing.T) {
	b := NewBroker(func(_ context.Context, p Plan) (Snapshot, error) {
		s := testSnapshot(p)
		s.Fluxes[0].Assignment.Revision++
		return s, nil
	})
	peer := Peer{UID: 1001, GID: 1001, PID: 123}
	p := testPlan()
	ticket, e := b.Issue(peer, p)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = b.register(context.Background(), peer, request(p, ticket)); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if _, ok := b.Registration(p.WorkerID); ok {
		t.Fatal("invalid registration")
	}
}
