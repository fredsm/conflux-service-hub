package main

import (
	"context"
	"encoding/json"
	"runtime"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/management"
	"github.com/fredsm/conflux-service-hub/internal/core"
)

var version = "0.0.1-dev"
var commit = "unknown"
var buildDate = "unknown"

func main() {
	if err := run(); err != nil {
		slog.Error("CONFLUX stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("listen", "127.0.0.1:8443", "loopback management address (HTTP bootstrap only)")
	database := flag.String("database", "data/conflux.db", "local SQLite database path")
	showVersion := flag.Bool("version", false, "print version")
	buildInfo := flag.Bool("build-info", false, "print JSON build metadata")
	flag.Parse()
	if *buildInfo {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"version": version, "commit": commit, "build_date": buildDate, "os": runtime.GOOS, "arch": runtime.GOARCH, "database_schema": 3, "release_format": 1})
	}
	if *showVersion { fmt.Println(version); return nil }
	host, _, err := net.SplitHostPort(*addr)
	if err != nil { return err }
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() { return errors.New("bootstrap management must bind to a loopback IP") }
	listener, err := net.Listen("tcp", *addr)
	if err != nil { return err }
	defer listener.Close()
	startup, cancelStartup := context.WithTimeout(context.Background(), 15*time.Second)
	app, err := core.Open(startup, *database)
	cancelStartup()
	if err != nil { return err }
	defer app.Close()
	server := &http.Server{Handler: management.HandlerWithCore(version, app.Store.Health, app.Library.Catalog, app.Orchestrator.List, app.Orchestrator.Events), ReadHeaderTimeout: 5*time.Second, ReadTimeout: 15*time.Second, WriteTimeout: 15*time.Second, IdleTimeout: 30*time.Second, MaxHeaderBytes: 32<<10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func(){ done <- server.Serve(listener) }()
	slog.Info("CONFLUX bootstrap ready", "address", listener.Addr().String(), "version", version)
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) { return nil }; return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}
