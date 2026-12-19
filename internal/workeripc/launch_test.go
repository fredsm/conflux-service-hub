package workeripc

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestInheritedLaunchFrames(t *testing.T) {
	p := Plan{WorkerID: "worker", Mode: "dedicated-worker", Assignments: []Assignment{{FluxID: "proxy", Revision: 1}}}
	path, e := filepath.Abs("w.sock")
	if e != nil {
		t.Fatal(e)
	}
	path = filepath.VolumeName(path) + string(filepath.Separator) + "w.sock"
	l := Launch{Version: Version, Core: Peer{UID: 1000, GID: 1000, PID: 100}, Socket: path, Plan: p, Ticket: strings.Repeat("ab", 32)}
	var buf bytes.Buffer
	if e = WriteLaunch(&buf, l); e != nil {
		t.Fatal(e)
	}
	got, e := ReadLaunch(&buf)
	if e != nil || !got.Plan.Matches(p) || got.Ticket != l.Ticket || got.Core != l.Core {
		t.Fatal("launch round trip", e)
	}
	if e = WriteReady(&buf, p); e != nil {
		t.Fatal(e)
	}
	q := p.Clone()
	q.Assignments[0].Revision++
	if e = ReadReady(&buf, q); e == nil {
		t.Fatal("wrong assignment accepted")
	}
	l.Ticket = "invalid"
	if e = WriteLaunch(&buf, l); e == nil {
		t.Fatal("invalid ticket accepted")
	}
}
