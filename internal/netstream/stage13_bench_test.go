package netstream

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// Includes TCP connection setup and close; does not claim steady-state relay throughput.
func BenchmarkStage13TCPSession(b *testing.B) {
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		b.Fatal(e)
	}
	defer l.Close()
	pair := func() (*net.TCPConn, *net.TCPConn) {
		c, e := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
		if e != nil {
			b.Fatal(e)
		}
		s, e := l.AcceptTCP()
		if e != nil {
			c.Close()
			b.Fatal(e)
		}
		return c, s
	}
	payload := make([]byte, 64<<10)
	b.SetBytes(int64(len(payload)) * 2)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		client, in := pair()
		out, server := pair()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		done := make(chan error, 1)
		go func() {
			counts, e := Relay(ctx, in, out, 3*time.Second, int64(len(payload))*2)
			if e == nil && (counts.ToClient != int64(len(payload)) || counts.ToDestination != int64(len(payload))) {
				e = io.ErrUnexpectedEOF
			}
			done <- e
		}()
		server.SetDeadline(time.Now().Add(5 * time.Second))
		client.SetDeadline(time.Now().Add(5 * time.Second))
		serverDone := make(chan error, 1)
		go func() {
			n, e := io.Copy(io.Discard, server)
			if e == nil && n != int64(len(payload)) {
				e = io.ErrUnexpectedEOF
			}
			if e == nil {
				_, e = io.Copy(server, bytes.NewReader(payload))
			}
			if e == nil {
				e = server.CloseWrite()
			}
			serverDone <- e
		}()
		_, writeErr := io.Copy(client, bytes.NewReader(payload))
		closeErr := client.CloseWrite()
		n, readErr := io.Copy(io.Discard, client)
		client.Close()
		serverErr := <-serverDone
		server.Close()
		relayErr := <-done
		cancel()
		if writeErr != nil || closeErr != nil || readErr != nil || serverErr != nil || relayErr != nil || n != int64(len(payload)) {
			b.Fatal(writeErr, closeErr, readErr, serverErr, relayErr, n)
		}
	}
}
