package workeripc

import (
	"context"
	"net"
	"sync"
)

// Register performs a one-shot handshake with an explicitly expected Core
// process identity. The ticket must come from the trusted launch channel,
// never a command line, environment dump, persistent file, or HTTP API.
func Register(ctx context.Context, path string, expected Peer, p Plan, ticket string) (Snapshot, error) {
	if p.Validate() != nil || !expected.valid() || len(ticket) != 64 {
		return Snapshot{}, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, RegistrationTimeout)
	defer cancel()
	conn, e := dialPeer(ctx, path, expected)
	if e != nil {
		return Snapshot{}, e
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if e = conn.SetDeadline(deadline); e != nil {
		return Snapshot{}, ErrUnavailable
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if e = writeFrame(conn, registerRequest{Version: Version, Operation: "register", WorkerID: p.WorkerID, Ticket: ticket}); e != nil {
		return Snapshot{}, ErrUnavailable
	}
	var reply registerReply
	if e = readFrame(conn, &reply); e != nil {
		return Snapshot{}, ErrProtocol
	}
	if reply.Version != Version {
		return Snapshot{}, ErrProtocol
	}
	switch reply.Code {
	case "registered":
		if reply.Snapshot == nil || reply.Snapshot.Validate(p) != nil || ctx.Err() != nil {
			return Snapshot{}, ErrProtocol
		}
		return *reply.Snapshot, nil
	case "denied":
		return Snapshot{}, ErrDenied
	case "unavailable":
		return Snapshot{}, ErrUnavailable
	default:
		return Snapshot{}, ErrProtocol
	}
}

// The connection handles exactly one request. No arbitrary administrative
// action, assignment, resource ID, secret ID or streaming operation exists.
func serveConnection(parent context.Context, b *Broker, conn net.Conn, peer Peer) {
	defer conn.Close()
	ctx, cancel := context.WithTimeout(parent, RegistrationTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var req registerRequest
	if readFrame(conn, &req) != nil {
		return
	}
	if req.Version != Version {
		_ = writeFrame(conn, registerReply{Version: Version, Code: "unsupported_version"})
		return
	}
	s, l, e := b.register(ctx, peer, req)
	if e != nil {
		code := "denied"
		if e == ErrUnavailable {
			code = "unavailable"
		}
		_ = writeFrame(conn, registerReply{Version: Version, Code: code})
		return
	}
	if writeFrame(conn, registerReply{Version: Version, Code: "registered", Snapshot: &s}) != nil || ctx.Err() != nil {
		b.discard(req.WorkerID, l)
	}
}

// A bounded accept loop closes excess connections immediately. All admitted
// connections have deadlines and are closed on server shutdown.
func serve(ctx context.Context, l *net.UnixListener, b *Broker) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	slots := make(chan struct{}, MaxConnections)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	for {
		conn, e := l.AcceptUnix()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return ErrUnavailable
		}
		select {
		case slots <- struct{}{}:
			peer, e := socketPeer(conn)
			if e != nil || !peer.valid() {
				conn.Close()
				<-slots
				continue
			}
			wg.Add(1)
			go func() { defer wg.Done(); defer func() { <-slots }(); serveConnection(ctx, b, conn, peer) }()
		default:
			conn.Close()
		}
	}
}
