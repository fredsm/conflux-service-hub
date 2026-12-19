package workeripc

import (
	"encoding/hex"
	"io"
	"path/filepath"
)

// Launch is readable only from an inherited private pipe. It is not a socket
// request and must never be logged, persisted or accepted from management.
type Launch struct {
	Version        int    `json:"version"`
	Core           Peer   `json:"core"`
	Socket         string `json:"socket"`
	DispatchSocket string `json:"dispatch_socket,omitempty"`
	Plan           Plan   `json:"plan"`
	Ticket         string `json:"ticket"`
}

func (l Launch) valid() bool {
	if l.Version != Version || !l.Core.valid() || l.Plan.Validate() != nil || !filepath.IsAbs(l.Socket) || filepath.Clean(l.Socket) != l.Socket || len(l.Socket) >= 108 || len(l.Ticket) != 64 {
		return false
	}
	if l.DispatchSocket != "" && (!filepath.IsAbs(l.DispatchSocket) || filepath.Clean(l.DispatchSocket) != l.DispatchSocket || len(l.DispatchSocket) >= 108 || l.DispatchSocket == l.Socket) {
		return false
	}
	var raw [32]byte
	_, e := hex.Decode(raw[:], []byte(l.Ticket))
	clear(raw[:])
	return e == nil
}
func WriteLaunch(w io.Writer, l Launch) error {
	if !l.valid() {
		return ErrProtocol
	}
	return writeFrame(w, l)
}
func ReadLaunch(r io.Reader) (Launch, error) {
	var l Launch
	if e := readFrame(r, &l); e != nil || !l.valid() {
		return Launch{}, ErrProtocol
	}
	return l, nil
}

// Ready confirms that the child received and constructed the exact catalog.
// It is not an execution admission or heartbeat.
type Ready struct {
	Version int  `json:"version"`
	Plan    Plan `json:"plan"`
}

func WriteReady(w io.Writer, p Plan) error {
	if p.Validate() != nil {
		return ErrProtocol
	}
	return writeFrame(w, Ready{Version: Version, Plan: p})
}
func ReadReady(r io.Reader, p Plan) error {
	var a Ready
	if e := readFrame(r, &a); e != nil || a.Version != Version || !a.Plan.equal(p) || p.Validate() != nil {
		return ErrProtocol
	}
	return nil
}
func (p Plan) Matches(q Plan) bool { return p.equal(q) }
