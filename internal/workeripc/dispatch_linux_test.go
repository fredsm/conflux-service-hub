//go:build linux

package workeripc

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestAuthenticatedDispatchStreaming(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("unprivileged user required")
	}
	dir, e := os.MkdirTemp("", "cfx-dispatch-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(dir)
	path := filepath.Join(dir, "d.sock")
	core := Peer{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), PID: int32(os.Getpid())}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	bound := make(chan struct{})
	done := make(chan error, 1)
	payload := bytes.Repeat([]byte("x"), 2<<20)
	go func() {
		done <- ServeDispatch(ctx, path, core, bound, func(_ context.Context, q DispatchRequest, conn net.Conn) error {
			if e := WriteDispatchResponse(conn, DispatchResponse{Version: Version, Assignment: q.Assignment, Status: 200, Header: http.Header{"Content-Length": {strconv.Itoa(len(payload))}, "Cache-Control": {"public, max-age=3600"}}}); e != nil {
				return e
			}
			w := NewChunkWriter(conn, int64(len(payload)))
			if _, e := w.Write(payload); e != nil {
				return e
			}
			return w.Finish()
		})
	}()
	select {
	case <-bound:
	case e := <-done:
		t.Fatal(e)
	case <-time.After(5 * time.Second):
		t.Fatal("bind timeout")
	}
	q := DispatchRequest{Version: Version, Assignment: Assignment{FluxID: "test", Revision: 1}, Method: "GET", Path: "/x", Prefix: "/", Action: "read"}
	wrong := core
	wrong.PID++
	if committed, e := Exchange(ctx, path, wrong, q, httptest.NewRecorder(), 4<<20); committed || !errors.Is(e, ErrDenied) {
		t.Fatal(committed, e)
	}
	w := httptest.NewRecorder()
	if committed, e := Exchange(ctx, path, core, q, w, 4<<20); !committed || e != nil || !bytes.Equal(w.Body.Bytes(), payload) {
		t.Fatal(committed, e, w.Body.Len())
	}
	// An admission revoked before headers must expose no worker response.
	checks := 0
	w = httptest.NewRecorder()
	guard := func(context.Context) error {
		checks++
		if checks >= 2 {
			return ErrDenied
		}
		return nil
	}
	if committed, e := ExchangeGuarded(ctx, path, core, q, w, 4<<20, guard); committed || !errors.Is(e, ErrDenied) || w.Body.Len() != 0 || len(w.Header()) != 0 {
		t.Fatal(committed, e, checks, w.Body.Len(), w.Header())
	}
	// Once committed, revocation aborts the body at the next bounded write.
	checks = 0
	w = httptest.NewRecorder()
	guard = func(context.Context) error {
		checks++
		if checks >= 4 {
			return ErrDenied
		}
		return nil
	}
	if committed, e := ExchangeGuarded(ctx, path, core, q, w, 4<<20, guard); !committed || !errors.Is(e, ErrDenied) || w.Body.Len() == 0 || w.Body.Len() > 32<<10 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(committed, e, checks, w.Body.Len(), w.Header())
	}
	w = httptest.NewRecorder()
	if committed, e := ExchangeGuarded(ctx, path, core, q, w, 4<<20, func(context.Context) error { return nil }); !committed || e != nil || !bytes.Equal(w.Body.Bytes(), payload) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(committed, e, w.Body.Len())
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown timeout")
	}
}
