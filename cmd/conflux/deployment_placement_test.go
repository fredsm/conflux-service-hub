//go:build linux

package main

import (
	"strings"
	"testing"
)

func TestDeploymentPlacement(t *testing.T) {
	for _, test := range []struct {
		name, workers, ingress, dir, os string
		uid                             int
		invalid                         bool
		socket                          string
	}{
		{name: "default", os: "linux", uid: 1000},
		{name: "embedded explicit", workers: "false", ingress: "false", os: "linux", uid: 1000},
		{name: "workers only", workers: "true", os: "linux", uid: 1000, socket: "/run/conflux/worker.sock"},
		{name: "both", workers: "true", ingress: "true", dir: "/tmp/cfx-private", os: "linux", uid: 1000, socket: "/tmp/cfx-private/worker.sock"},
		{name: "ingress only", ingress: "true", os: "linux", uid: 1000},
		{name: "bad bool", workers: "TRUE", os: "linux", uid: 1000, invalid: true},
		{name: "disabled path", dir: "/tmp/cfx", os: "linux", uid: 1000, invalid: true},
		{name: "relative", workers: "true", dir: "tmp", os: "linux", uid: 1000, invalid: true},
		{name: "unclean", workers: "true", dir: "/tmp/../run", os: "linux", uid: 1000, invalid: true},
		{name: "root directory", workers: "true", dir: "/", os: "linux", uid: 1000, invalid: true},
		{name: "long directory", workers: "true", dir: "/" + strings.Repeat("x", 81), os: "linux", uid: 1000, invalid: true},
		{name: "root uid", workers: "true", os: "linux", uid: 0, invalid: true},
		{name: "root ingress", ingress: "true", os: "linux", uid: 0, invalid: true},
		{name: "unsupported os", ingress: "true", os: "windows", uid: 1000, invalid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			env := map[string]string{"CONFLUX_ENABLE_WORKERS": test.workers, "CONFLUX_ENABLE_INDEPENDENT_INGRESS": test.ingress, "CONFLUX_WORKER_RUNTIME_DIR": test.dir}
			p, e := readDeploymentPlacement(func(k string) string { return env[k] }, test.os, test.uid)
			if (e != nil) != test.invalid {
				t.Fatal(p, e)
			}
			if e == nil && (p.workers != (test.workers == "true") || p.ingress != (test.ingress == "true") || p.socket != test.socket) {
				t.Fatal(p)
			}
		})
	}
}
