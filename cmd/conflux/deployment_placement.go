package main

import (
	"errors"
	"path/filepath"
)

const defaultWorkerRuntime = "/run/conflux"

type deploymentPlacement struct {
	workers, ingress bool
	socket           string
}

// Only the local deployment environment can opt in; unknown values fail closed.
// Administrative offline commands do not start or validate process placement.
func readDeploymentPlacement(getenv func(string) string, goos string, uid int) (deploymentPlacement, error) {
	var p deploymentPlacement
	parse := func(key string) (bool, error) {
		switch getenv(key) {
		case "", "false":
			return false, nil
		case "true":
			return true, nil
		default:
			return false, errors.New("invalid " + key + ": expected true or false")
		}
	}
	var err error
	if p.workers, err = parse("CONFLUX_ENABLE_WORKERS"); err != nil {
		return p, err
	}
	if p.ingress, err = parse("CONFLUX_ENABLE_INDEPENDENT_INGRESS"); err != nil {
		return p, err
	}
	dir := getenv("CONFLUX_WORKER_RUNTIME_DIR")
	if !p.workers && dir != "" {
		return p, errors.New("worker runtime directory requires worker opt-in")
	}
	if (p.workers || p.ingress) && (goos != "linux" || uid <= 0) {
		return p, errors.New("independent placement requires unprivileged Linux")
	}
	if p.workers {
		if dir == "" {
			dir = defaultWorkerRuntime
		}
		// Reserve space for the per-child temporary directory and dispatch socket.
		// The IPC transport independently checks ownership, modes and ancestors.
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" || len(dir) > 80 {
			return p, errors.New("invalid worker runtime directory")
		}
		p.socket = filepath.Join(dir, "worker.sock")
	}
	return p, nil
}
