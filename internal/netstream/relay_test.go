package netstream

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func pair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	c, e := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	if e != nil {
		t.Fatal(e)
	}
	s, e := l.AcceptTCP()
	if e != nil {
		c.Close()
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	return c, s
}
func TestRelayHalfCloseAndBudget(t *testing.T) {
	client, in := pair(t)
	out, server := pair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		counts, e := Relay(ctx, in, out, time.Second, 100)
		if e == nil && (counts.ToDestination != 4 || counts.ToClient != 5) {
			e = errors.New("bad counters")
		}
		result <- e
	}()
	server.SetDeadline(time.Now().Add(2 * time.Second))
	client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, e := client.Write([]byte("ping")); e != nil {
		t.Fatal(e)
	}
	if e := client.CloseWrite(); e != nil {
		t.Fatal(e)
	}
	data, e := io.ReadAll(server)
	if e != nil || string(data) != "ping" {
		t.Fatal(string(data), e)
	}
	if _, e = server.Write([]byte("reply")); e != nil {
		t.Fatal(e)
	}
	server.CloseWrite()
	data, e = io.ReadAll(client)
	if e != nil || string(data) != "reply" {
		t.Fatal(string(data), e)
	}
	if e = <-result; e != nil {
		t.Fatal(e)
	}
}
func TestRelayIdleAndLimit(t *testing.T) {
	for _, limit := range []bool{false, true} {
		client, in := pair(t)
		out, _ := pair(t)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		done := make(chan error, 1)
		go func() { _, e := Relay(ctx, in, out, 100*time.Millisecond, 3); done <- e }()
		if limit {
			_, _ = client.Write([]byte("oversize"))
		}
		e := <-done
		cancel()
		if limit && !errors.Is(e, ErrLimit) || !limit && !errors.Is(e, ErrIdle) {
			t.Fatal(limit, e)
		}
	}
}
