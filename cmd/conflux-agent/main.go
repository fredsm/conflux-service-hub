// conflux-agent is a native, outbound-only remote-node heartbeat process.
// It supports only leased, in-memory static Direct Handler execution.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/remoteagent"
	"github.com/fredsm/conflux-service-hub/internal/topology"
)

var version = "0.0.1-dev"

func run() error {
	node := flag.String("node-id", os.Getenv("CONFLUX_AGENT_NODE_ID"), "registered remote node ID")
	core := flag.String("core-url", os.Getenv("CONFLUX_AGENT_CORE_URL"), "direct HTTPS Core agent origin")
	identity := flag.String("core-identity", os.Getenv("CONFLUX_AGENT_CORE_IDENTITY"), "expected Core identity")
	ca := flag.String("ca", os.Getenv("CONFLUX_AGENT_SERVER_CA"), "explicit Core server CA PEM")
	cert := flag.String("cert", os.Getenv("CONFLUX_AGENT_CERT"), "agent client certificate chain PEM")
	key := flag.String("key", os.Getenv("CONFLUX_AGENT_KEY"), "private agent key PEM (mode 0600)")
	show := flag.Bool("version", false, "print version")
	flag.Parse()
	if flag.NArg() != 0 {
		return remoteagent.ErrInvalid
	}
	if *show {
		fmt.Println(version)
		return nil
	}
	if runtime.GOOS != "linux" || os.Geteuid() <= 0 {
		return errors.New("remote agent requires unprivileged Linux")
	}
	origin, e := remoteagent.Origin(*core)
	if e != nil {
		return e
	}
	h := remoteagent.Heartbeat{Protocol: remoteagent.Protocol, NodeID: *node, CoreIdentity: *identity, Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH, Features: []string{"heartbeat-v1", remoteagent.StaticFeature}, Capabilities: []topology.Capability{remoteagent.StaticCapability()}}
	if h.Validate() != nil {
		return remoteagent.ErrInvalid
	}
	roots, e := remoteagent.LoadTrust(*ca, time.Now())
	if e != nil {
		return e
	}
	pair, e := remoteagent.LoadPair(*cert, *key)
	if e != nil {
		return e
	}
	client := remoteagent.NewClient(pair, roots)
	defer client.CloseIdleConnections()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	delay := remoteagent.Interval
	online := false
	var supervisor remoteagent.Supervisor
	defer supervisor.Clear()
	for {
		started := time.Now()
		h.Observed = supervisor.Observe(started)
		ack, sendErr := remoteagent.Send(ctx, client, origin, h)
		e = sendErr
		if e == nil {
			h.Result, e = supervisor.Apply(h, ack, started, time.Now())
		} else {
			supervisor.Clear()
		}
		if ctx.Err() != nil {
			return nil
		}
		if e == nil {
			if !online {
				slog.Info("Core heartbeat authenticated")
			}
			online = true
			delay = remoteagent.Interval
		} else {
			if online {
				slog.Warn("Core heartbeat unavailable")
			}
			online = false
			if errors.Is(e, remoteagent.ErrUnauthorized) || errors.Is(e, remoteagent.ErrInvalid) {
				return e
			}
			delay = min(delay*2, 60*time.Second)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
func main() {
	if e := run(); e != nil {
		slog.Error("CONFLUX agent stopped", "error", e)
		os.Exit(1)
	}
}
