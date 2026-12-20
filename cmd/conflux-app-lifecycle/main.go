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
	target := flag.String("target", "", "host-provisioned target")
	online := flag.Bool("online", false, "poll one approved operation using host-provisioned HTTPS agent credentials")
	flag.Parse()
	if flag.NArg() != 0 || !software.ValidID(*target) || os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "root host operator and exact target required")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	if *online {
		receipt, e := software.RunOnlineLifecycle(ctx, *target)
		if receipt != nil {
			_ = json.NewEncoder(os.Stdout).Encode(receipt)
		}
		if e != nil {
			fmt.Fprintln(os.Stderr, "online lifecycle pending or refused:", e)
			os.Exit(1)
		}
		return
	}
	// Request comes from stdin, never a root-opened operator-supplied path.
	var req software.LifecycleRequest
	if e := software.ReadInstallJSON(os.Stdin, &req); e != nil {
		fmt.Fprintln(os.Stderr, "invalid lifecycle request")
		os.Exit(1)
	}
	receipt, e := software.RunHostLifecycle(ctx, *target, req)
	if e != nil {
		fmt.Fprintln(os.Stderr, "lifecycle refused or interrupted:", e)
		os.Exit(1)
	}
	if e = json.NewEncoder(os.Stdout).Encode(receipt); e != nil {
		os.Exit(1)
	}
}
