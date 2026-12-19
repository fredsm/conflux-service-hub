// Package ingress owns the optional process-separated TCP acceptor. Only
// accepted socket descriptors cross the private channel; TLS and HTTP stay in Core.
package ingress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

const ChildArgument = "--ingress-bootstrap"
const (
	BootstrapTimeout = 5 * time.Second
	AcceptLease      = time.Second
	ExchangeTimeout  = 3 * time.Second
	ShutdownGrace    = 2 * time.Second
)

var (
	ErrDenied      = errors.New("ingress launch denied")
	ErrProtocol    = errors.New("invalid ingress protocol")
	ErrUnavailable = errors.New("ingress owner unavailable")
	ErrUnsupported = errors.New("independent ingress requires Linux")
)

// OwnerListener reports the process owning the bound TCP socket. Accepted
// connections are owned exclusively by the caller after handoff.
type OwnerListener interface {
	net.Listener
	PID() int
	Done() <-chan struct{}
	Wait(context.Context) error
}

func validateAddress(network, address string) (netip.AddrPort, error) {
	a, e := netip.ParseAddrPort(address)
	if e != nil || a.Port() == 0 || a.String() != address || a.Addr().Zone() != "" || a.Addr().Is4In6() || a.Addr().IsMulticast() {
		return netip.AddrPort{}, ErrDenied
	}
	if network == "tcp4" && a.Addr().Is4() || network == "tcp6" && a.Addr().Is6() {
		return a, nil
	}
	return netip.AddrPort{}, ErrDenied
}
func Listen(ctx context.Context, network, address string) (OwnerListener, error) {
	a, e := validateAddress(network, address)
	if e != nil {
		return nil, e
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	return listen(ctx, network, a)
}
