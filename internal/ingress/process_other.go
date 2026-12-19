//go:build !linux

package ingress

import (
	"context"
	"net/netip"
)

func Supported() bool { return false }
func listen(context.Context, string, netip.AddrPort) (OwnerListener, error) {
	return nil, ErrUnsupported
}
func RunChild() error { return ErrUnsupported }
