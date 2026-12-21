//go:build linux

package core

import (
	"os"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/ingress"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == ingress.ChildArgument {
		if ingress.RunChild() != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestIndependentNetworkProxies(t *testing.T) {
	if !ingress.Supported() {
		t.Skip("unprivileged Linux required")
	}
	t.Run("tcp", func(t *testing.T) { testTCPProxy(t, false, true) })
	t.Run("tcp_mtls", func(t *testing.T) { testTCPProxy(t, true, true) })
	t.Run("forward_connect_socks", func(t *testing.T) { testForwardProxy(t, true) })
	t.Run("udp_remains_embedded", func(t *testing.T) { testUDPRelay(t, true) })
}
