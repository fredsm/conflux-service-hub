// conflux-install-agent is manually launched under the host-provisioned
// installer identity. No network, shell, database or service activation.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "installation refused:", e)
		os.Exit(1)
	}
}
func run() error {
	target := flag.String("target", "", "host-provisioned target ID")
	planPath := flag.String("plan", "", "local JSON handoff file; artifact is read from stdin")
	flag.Parse()
	if os.Geteuid() < 100 || flag.NArg() != 0 || !software.ValidID(*target) || *planPath == "" {
		return software.ErrInvalid
	}
	st, e := os.Stat(*planPath)
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 64<<10 {
		return software.ErrInvalid
	}
	f, e := os.Open(*planPath)
	if e != nil {
		return software.ErrInvalid
	}
	defer f.Close()
	var p software.InstallPlan
	if e = software.ReadInstallJSON(f, &p); e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	// Closing stdin also interrupts a blocked pipe read when the deadline elapses.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = os.Stdin.Close()
		case <-done:
		}
	}()
	result, e := software.InstallAgent(ctx, *target, p, os.Stdin)
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
