//go:build !linux

package updatecontrol

import (
	"context"
	"net"
)

// Never fall back to an unauthenticated socket on an unsupported platform.
func dialTrustedUnix(context.Context, string, uint32) (net.Conn, error) { return nil, ErrUnavailable }
