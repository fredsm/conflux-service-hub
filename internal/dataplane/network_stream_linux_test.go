//go:build linux

package dataplane

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/ingress"
)

func TestIndependentNetworkIngressOwnerExit(t *testing.T) {
	if !ingress.Supported() {
		t.Skip("unprivileged Linux required")
	}
	for _, protocol := range []string{connectivity.TCPProtocol, connectivity.ForwardProxyProtocol} {
		t.Run(protocol, func(t *testing.T) {
			m := bareNetworkManager()
			m.independent = true
			p := networkTestPlan(t, protocol)
			counter := &listenerCounters{}
			entered := make(chan struct{})
			if e := m.startNetworkStream(context.Background(), p, 1, counter, func(ctx context.Context, c net.Conn) { close(entered); _, _ = io.Copy(c, c) }); e != nil {
				t.Fatal(e)
			}
			l := m.live[p.ID]
			defer l.stopNetwork()
			if l.owner != "independent" || l.pid <= 0 || l.process == nil {
				t.Fatal("missing process ownership")
			}
			c, e := net.DialTimeout("tcp", p.Listener.Address, time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("no descriptor handoff")
			}
			if _, e = io.WriteString(c, "ok"); e != nil {
				t.Fatal(e)
			}
			b := make([]byte, 2)
			if _, e = io.ReadFull(c, b); e != nil || string(b) != "ok" {
				t.Fatal(string(b), e)
			}
			// The one listener slot is occupied: owner exit must still cancel the
			// session rather than wait for another user connection.
			child, e := os.FindProcess(l.pid)
			if e != nil {
				t.Fatal(e)
			}
			if e = child.Kill(); e != nil {
				t.Fatal(e)
			}
			waitNetworkDone(t, l)
			if _, e = c.Read(make([]byte, 1)); e == nil {
				t.Fatal("owner death left old session")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if e = l.process.Wait(ctx); e != nil {
				t.Fatal(e)
			}
			if s := m.netGuard.Snapshot(time.Now()); s.ActiveStreams != 0 {
				t.Fatal(s)
			}
			if s := m.netBudget.Snapshot(); s.ActiveSessions != 0 || s.ReservedBufferBytes != 0 {
				t.Fatal(s)
			}
			if m.observed(Status{ID: p.ID, State: "running"}).Code != "owner_exited" {
				t.Fatal("owner exit not observable")
			}
			checkClosed(t, p.Listener.Address)
		})
	}
}
