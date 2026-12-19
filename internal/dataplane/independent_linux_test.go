//go:build linux

package dataplane

import (
	"github.com/fredsm/conflux-service-hub/internal/ingress"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == ingress.ChildArgument {
		if ingress.RunChild() != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
func TestIndependentIngressTLSRoutingAuthorizationRecovery(t *testing.T) {
	if !ingress.Supported() {
		t.Skip("unprivileged service identity required")
	}
	testLiveListenerRoutingAuthorizationAndRecovery(t, true)
}
