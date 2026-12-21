//go:build linux

package core

import (
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/ingress"
)

func TestIndependentNetworkProxies(t *testing.T) {
	if !ingress.Supported() {
		t.Skip("unprivileged Linux required")
	}
	t.Run("tcp", func(t *testing.T) { testTCPProxy(t, false, true) })
	t.Run("tcp_mtls", func(t *testing.T) { testTCPProxy(t, true, true) })
	t.Run("forward_connect_socks", func(t *testing.T) { testForwardProxy(t, true) })
	t.Run("udp_remains_embedded", func(t *testing.T) { testUDPRelay(t, true) })
}
