package workeripc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"testing"
)

func TestBoundedChunkStreaming(t *testing.T) {
	var wire bytes.Buffer
	data := bytes.Repeat([]byte("abcdef"), 200000)
	w := NewChunkWriter(&wire, int64(len(data)))
	if n, e := w.Write(data); e != nil || n != len(data) {
		t.Fatal(n, e)
	}
	if _, e := w.Write([]byte("extra")); !errors.Is(e, ErrProtocol) {
		t.Fatal(e)
	}
	if e := w.Finish(); e != nil {
		t.Fatal(e)
	}
	got, e := io.ReadAll(NewChunkReader(&wire, int64(len(data))))
	if e != nil || !bytes.Equal(got, data) {
		t.Fatal(len(got), e)
	}
	var bad [4]byte
	binary.BigEndian.PutUint32(bad[:], MaxChunk+1)
	if _, e = io.ReadAll(NewChunkReader(bytes.NewReader(bad[:]), MaxStreamBytes)); !errors.Is(e, ErrProtocol) {
		t.Fatal(e)
	}
	wire.Reset()
	w = NewChunkWriter(&wire, 10)
	_, _ = w.Write([]byte("abc"))
	if _, e = io.ReadAll(NewChunkReader(&wire, 10)); !errors.Is(e, io.ErrUnexpectedEOF) {
		t.Fatal("missing terminator", e)
	}
}
func TestDispatchEnvelopeFences(t *testing.T) {
	a := Assignment{FluxID: "test", Revision: 2}
	q := DispatchRequest{Version: Version, Assignment: a, Method: "GET", Path: "/api/item", Prefix: "/api", Action: "read"}
	if !q.Valid() {
		t.Fatal(q)
	}
	q.Path = "/apix/item"
	if q.Valid() {
		t.Fatal("prefix mismatch")
	}
	q.Path = "/api/item"
	q.Method = "PUT"
	if q.Valid() {
		t.Fatal("action mismatch")
	}
	r := DispatchResponse{Version: Version, Assignment: a, Status: 200, Header: http.Header{"Content-Type": {"text/plain"}}}
	if !r.Valid(a) {
		t.Fatal(r)
	}
	stale := a
	stale.Revision++
	if r.Valid(stale) {
		t.Fatal("stale response")
	}
	r.Header.Set("Set-Cookie", "secret")
	if r.Valid(a) {
		t.Fatal("unsafe header")
	}
}
