package forwardflux

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/netstream"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/security"
)

// watchForward applies the same exact-lease, identity, policy and peer
// rechecks to HTTP, CONNECT and SOCKS5 for the lifetime of a socket.
func watchForward(ctx context.Context, client, upstream net.Conn, target runtime.ForwardTarget, method string, peer netip.AddrPort, a runtime.ForwardAdmission) (context.Context, func()) {
	life, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	stop := context.AfterFunc(life, func() { client.Close(); upstream.Close() })
	go func() {
		defer close(done)
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-life.Done():
				return
			case <-tick.C:
				if a.Check(life, target, method, peer) != nil {
					cancel()
					return
				}
			}
		}
	}()
	return life, func() { stop(); cancel(); <-done }
}

const socksVersion = 5

func socksReply(c net.Conn, code byte, bound netip.AddrPort) error {
	// Errors have no destination detail. Success carries the local bound
	// address of the connected socket, as required by SOCKS5 CONNECT.
	reply := []byte{socksVersion, code, 0, 1, 0, 0, 0, 0, 0, 0}
	if code == 0 && bound.IsValid() {
		ip := bound.Addr().Unmap()
		if ip.Is4() {
			a := ip.As4()
			copy(reply[4:8], a[:])
		} else if ip.Is6() {
			a := ip.As16()
			reply = append([]byte{socksVersion, code, 0, 4}, a[:]...)
			reply = append(reply, 0, 0)
		}
		binary.BigEndian.PutUint16(reply[len(reply)-2:], bound.Port())
	}
	_, e := c.Write(reply)
	return e
}
func socksFailure(c net.Conn, code byte) error {
	_ = c.SetWriteDeadline(time.Now().Add(time.Second))
	_ = socksReply(c, code, netip.AddrPort{})
	return flux.ErrNetworkUnavailable
}

// Called only after TLS ALPN "socks5" on the mandatory-mTLS forward listener.
// The SOCKS no-auth method means "no additional SOCKS credential"; the actual
// identity/scope is the enrolled TLS client checked by ForwardAccess.
func serveSOCKS5(ctx context.Context, c net.Conn, s flux.NetworkSettings, a runtime.ForwardAdmission) error {
	defer c.Close()
	if !s.AllowSOCKS5 {
		return flux.ErrNetworkUnavailable
	}
	idle := time.Duration(s.IdleSeconds) * time.Second
	if e := c.SetDeadline(time.Now().Add(min(idle, 5*time.Second))); e != nil {
		return e
	}
	var greeting [2]byte
	if _, e := io.ReadFull(c, greeting[:]); e != nil {
		return e
	}
	if greeting[0] != socksVersion || greeting[1] == 0 || greeting[1] > 32 {
		return flux.ErrNetworkUnavailable
	}
	methods := make([]byte, int(greeting[1]))
	if _, e := io.ReadFull(c, methods); e != nil {
		return e
	}
	supported := false
	for _, m := range methods {
		if m == 0 {
			supported = true
		}
	}
	if !supported {
		_, _ = c.Write([]byte{socksVersion, 255})
		return flux.ErrNetworkUnavailable
	}
	if _, e := c.Write([]byte{socksVersion, 0}); e != nil {
		return e
	}
	var request [4]byte
	if _, e := io.ReadFull(c, request[:]); e != nil {
		return e
	}
	if request[0] != socksVersion || request[2] != 0 {
		return socksFailure(c, 1)
	}
	if request[1] != 1 {
		return socksFailure(c, 7)
	} // CONNECT only (no BIND/UDP ASSOCIATE).
	var host string
	switch request[3] {
	case 1:
		var addr [4]byte
		if _, e := io.ReadFull(c, addr[:]); e != nil {
			return e
		}
		host = netip.AddrFrom4(addr).String()
	case 4:
		var addr [16]byte
		if _, e := io.ReadFull(c, addr[:]); e != nil {
			return e
		}
		host = netip.AddrFrom16(addr).String()
	case 3:
		var size [1]byte
		if _, e := io.ReadFull(c, size[:]); e != nil {
			return e
		}
		if size[0] == 0 || size[0] > 253 {
			return socksFailure(c, 8)
		}
		b := make([]byte, int(size[0]))
		if _, e := io.ReadFull(c, b); e != nil {
			return e
		}
		host = string(b)
	default:
		return socksFailure(c, 8)
	}
	var port [2]byte
	if _, e := io.ReadFull(c, port[:]); e != nil {
		return e
	}
	target, e := authority(net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))), 0)
	if e != nil {
		return socksFailure(c, 8)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if e = c.SetDeadline(time.Time{}); e != nil {
		return e
	}
	method := security.SOCKS5ConnectMethod
	upstream, e := a.Dial(ctx, target, method)
	if e != nil {
		return socksFailure(c, 2)
	}
	defer upstream.Close()
	peer, e := netip.ParseAddrPort(upstream.RemoteAddr().String())
	if e != nil {
		return socksFailure(c, 1)
	}
	if e = a.Check(ctx, target, method, peer); e != nil {
		return socksFailure(c, 2)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	life, stop := watchForward(ctx, c, upstream, target, method, peer, a)
	defer stop()
	bound, e := netip.ParseAddrPort(upstream.LocalAddr().String())
	if e != nil {
		return socksFailure(c, 1)
	}
	if e = c.SetWriteDeadline(time.Now().Add(idle)); e != nil {
		return e
	}
	if e = socksReply(c, 0, bound); e != nil {
		return e
	}
	if e = c.SetDeadline(time.Time{}); e != nil {
		return e
	}
	counts, e := netstream.Relay(life, c, upstream, idle, s.MaxBytesPerSession)
	if a.Report != nil {
		a.Report(counts.ToDestination, counts.ToClient)
	}
	return e
}
